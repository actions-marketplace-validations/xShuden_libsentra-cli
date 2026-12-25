package guard

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/xShuden/libsentra-cli/internal/api"
	"github.com/xShuden/libsentra-cli/internal/policy"
)

// LookupProvider abstracts the LibSentra API operations required by guard.
type LookupProvider interface {
	Me(ctx context.Context) (api.AccountProfile, api.Response, error)
	LookupWithFeature(ctx context.Context, purl, feature string) (api.LookupResult, api.Response, error)
	ScanManifest(ctx context.Context, filename string, format string, body []byte) (api.Response, error)
}

// ExecFunc executes the wrapped package manager binary and returns its exit code.
type ExecFunc func(ctx context.Context, argv []string, stdin io.Reader, stdout, stderr io.Writer) (int, error)

// Options configures guard enforcement and execution behavior.
type Options struct {
	Strict              bool
	DryRun              bool
	NonInteractive      bool
	FailOn              policy.Threshold
	AllowUnverifiedTaps bool
	MDMManaged          bool
	MinReleaseAge       time.Duration
	NoScripts           bool
	NowFn               func() time.Time
	WebhookURL          string
	ReportBaseURL       string
	Resolver            *Resolver
	ExecFn              ExecFunc
	HTTPClient          *http.Client
}

// CheckRow records one evaluated package or manifest dependency verdict.
type CheckRow struct {
	Target  string
	Verdict string
	Action  string
	Details string
}

const (
	ExitOK           = 0
	ExitError        = 1
	ExitPolicyFailed = 3
)

// Run parses argv, vets extracted targets and lockfiles against LibSentra before install scripts run,
// blocks or prompts on threats, and otherwise executes the underlying package manager cleanly.
func Run(ctx context.Context, argv []string, client LookupProvider, opts Options, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return ExitError, errors.New("missing command to guard")
	}
	if opts.Resolver == nil {
		opts.Resolver = NewResolver(nil)
	}
	if opts.ExecFn == nil {
		opts.ExecFn = defaultExec
	}
	if opts.ReportBaseURL == "" {
		opts.ReportBaseURL = api.DefaultBaseURL
	}
	if opts.FailOn == "" {
		opts.FailOn = policy.ThresholdMalicious
	}
	if opts.NowFn == nil {
		opts.NowFn = time.Now
	}
	if opts.MinReleaseAge <= 0 {
		if rawHrs := strings.TrimSpace(os.Getenv("LIBSENTRA_GUARD_MIN_RELEASE_AGE_HOURS")); rawHrs != "" {
			if hrs, err := strconv.Atoi(rawHrs); err == nil && hrs > 0 {
				opts.MinReleaseAge = time.Duration(hrs) * time.Hour
			}
		}
	}
	if !opts.NoScripts && os.Getenv("LIBSENTRA_GUARD_NO_SCRIPTS") == "1" {
		opts.NoScripts = true
	}
	mdmLocked := opts.MDMManaged || os.Getenv("LIBSENTRA_GUARD_MDM_LOCK") == "1"
	if mdmLocked {
		opts.Strict = true
	}
	webhookURL := strings.TrimSpace(opts.WebhookURL)
	if webhookURL == "" {
		webhookURL = strings.TrimSpace(os.Getenv("LIBSENTRA_GUARD_WEBHOOK_URL"))
	}

	if os.Getenv("LIBSENTRA_GUARD_BYPASS") == "1" {
		if mdmLocked {
			fmt.Fprintln(stderr, "libsentra guard: LIBSENTRA_GUARD_BYPASS=1 ignored under enterprise MDM lock.")
		} else {
			if opts.DryRun {
				return ExitOK, nil
			}
			return opts.ExecFn(ctx, argv, stdin, stdout, stderr)
		}
	}

	parsed := ParseCommand(argv)
	if !parsed.IsInstall || (len(parsed.Targets) == 0 && len(parsed.ManifestFiles) == 0) {
		if opts.DryRun {
			return ExitOK, nil
		}
		return opts.ExecFn(ctx, argv, stdin, stdout, stderr)
	}

	if client == nil {
		return ExitError, errors.New("LibSentra API client required for libsentra guard (sign up free at https://libsentra.com/account)")
	}
	prof, _, mErr := client.Me(ctx)
	if mErr != nil {
		return ExitError, mErr
	}
	if !planAllowsGuard(prof.Plan) {
		return ExitError, &api.APIError{
			StatusCode: 403,
			Message:    "Workstation install guard requires a valid LibSentra account (sign up free at https://libsentra.com/account)",
		}
	}

	var (
		rows           []CheckRow
		hasMalicious   bool
		hasSuspicious  bool
		hasUnknown     bool
		hasTapRisk     bool
		hasQuarantined bool
	)

	for _, t := range parsed.Targets {
		if t.IsDirectURL {
			hasSuspicious = true
			act := "WARN"
			if opts.Strict || opts.FailOn == policy.ThresholdSuspicious {
				act = "BLOCK"
			}
			rows = append(rows, CheckRow{
				Target:  t.RawSpec,
				Verdict: "DIRECT_URL_UNVETTED",
				Action:  act,
				Details: "direct remote URL/git spec bypasses registry vetting",
			})
			continue
		}
		if t.Ecosystem == "homebrew" {
			hr := opts.Resolver.InspectHomebrew(ctx, t)
			row := CheckRow{
				Target:  hr.Target,
				Verdict: hr.Verdict,
				Action:  "ALLOW",
				Details: hr.Summary,
			}
			switch hr.Verdict {
			case "MALICIOUS":
				hasMalicious = true
				row.Action = "BLOCK"
			case "SUSPICIOUS":
				if hr.Tap != "" && opts.AllowUnverifiedTaps {
					row.Action = "ALLOW (tap allowed)"
				} else {
					if hr.Tap != "" {
						hasTapRisk = true
					} else {
						hasSuspicious = true
					}
					if opts.Strict || opts.FailOn == policy.ThresholdSuspicious {
						row.Action = "BLOCK"
					} else {
						row.Action = "WARN"
					}
				}
			}
			rows = append(rows, row)
			continue
		}

		if client == nil {
			return ExitError, errors.New("LibSentra API client required to guard non-Homebrew ecosystems")
		}
		purlStr, rErr := opts.Resolver.ResolvePURL(ctx, t)
		if rErr != nil {
			hasUnknown = true
			act := "WARN"
			if opts.Strict {
				act = "BLOCK"
			}
			rows = append(rows, CheckRow{
				Target:  t.RawSpec,
				Verdict: "RESOLVE_ERROR",
				Action:  act,
				Details: rErr.Error(),
			})
			continue
		}

		res, _, lErr := client.LookupWithFeature(ctx, purlStr, "guard")
		if lErr != nil {
			var apiErr *api.APIError
			if errors.As(lErr, &apiErr) && apiErr.IsAuthOrQuota() {
				return ExitError, lErr
			}
			hasUnknown = true
			act := "WARN"
			if opts.Strict {
				act = "BLOCK"
			}
			rows = append(rows, CheckRow{
				Target:  purlStr,
				Verdict: "LOOKUP_ERROR",
				Action:  act,
				Details: lErr.Error(),
			})
			continue
		}

		verdictName := "UNANALYZED"
		action := "WARN"
		details := "queued for LibSentra analysis"
		if strings.EqualFold(res.Status, "analyzed") && res.Report != nil {
			verdictName = string(res.Report.Verdict)
			repLink := strings.TrimRight(opts.ReportBaseURL, "/") + "/report?purl=" + url.QueryEscape(purlStr)
			switch res.Report.Verdict {
			case "MALICIOUS":
				hasMalicious = true
				action = "BLOCK"
				details = repLink
			case "SUSPICIOUS":
				hasSuspicious = true
				if opts.Strict || opts.FailOn == policy.ThresholdSuspicious {
					action = "BLOCK"
				} else {
					action = "WARN"
				}
				details = repLink
			case "NO_MALWARE_DETECTED":
				action = "ALLOW"
				details = repLink
			default:
				hasUnknown = true
				if opts.Strict {
					action = "BLOCK"
				}
				details = repLink
			}
		} else {
			hasUnknown = true
			if opts.Strict {
				action = "BLOCK"
				details = "blocked unanalyzed package under --strict (queued)"
			}
		}
		if opts.MinReleaseAge > 0 && action != "BLOCK" {
			var relTS *time.Time
			if res.PublishedAt != nil && !res.PublishedAt.IsZero() {
				relTS = res.PublishedAt
			} else if res.Report != nil && res.Report.GeneratedAt != nil && !res.Report.GeneratedAt.IsZero() {
				relTS = res.Report.GeneratedAt
			}
			now := opts.NowFn().UTC()
			if relTS == nil {
				hasQuarantined = true
				verdictName = "COOLDOWN_QUARANTINE"
				action = "BLOCK"
				details = fmt.Sprintf("quarantined by release-age cooldown (publish timestamp unavailable; min age %s)", opts.MinReleaseAge)
			} else if age := now.Sub(relTS.UTC()); age < opts.MinReleaseAge {
				hasQuarantined = true
				verdictName = "COOLDOWN_QUARANTINE"
				action = "BLOCK"
				details = fmt.Sprintf("quarantined by release-age cooldown (age %s < min %s)", age.Round(time.Minute), opts.MinReleaseAge)
			}
		}
		if res.Campaign != nil && res.Campaign.ClusterID != "" && res.Campaign.TotalRelatedCount > 0 {
			campURL := strings.TrimRight(opts.ReportBaseURL, "/") + "/campaigns/" + res.Campaign.ClusterID
			campNote := fmt.Sprintf("campaign %s (%d related packages: %s)", res.Campaign.ClusterID, res.Campaign.TotalRelatedCount, campURL)
			if details != "" {
				details += " | " + campNote
			} else {
				details = campNote
			}
			fmt.Fprintf(stderr, "libsentra guard: WARNING — %s is linked to active campaign %s (%d related packages): %s\n",
				purlStr, res.Campaign.ClusterID, res.Campaign.TotalRelatedCount, campURL)
		}
		rows = append(rows, CheckRow{
			Target:  purlStr,
			Verdict: verdictName,
			Action:  action,
			Details: tagEphemeralDetails(details, t),
		})
	}

	if len(parsed.ManifestFiles) > 0 && client != nil {
		for _, mf := range parsed.ManifestFiles {
			mRows, mMal, mSusp, mUnk, mErr := inspectManifestFile(ctx, client, mf, opts)
			if mErr != nil {
				hasUnknown = true
				act := "WARN"
				if opts.Strict {
					act = "BLOCK"
				}
				rows = append(rows, CheckRow{
					Target:  mf,
					Verdict: "MANIFEST_ERROR",
					Action:  act,
					Details: mErr.Error(),
				})
				fmt.Fprintf(stderr, "libsentra guard: manifest check error %q: %v\n", mf, mErr)
				continue
			}
			rows = append(rows, mRows...)
			hasMalicious = hasMalicious || mMal
			hasSuspicious = hasSuspicious || mSusp
			hasUnknown = hasUnknown || mUnk
		}
	}

	if len(rows) > 0 {
		renderSummary(stderr, parsed.Manager, rows)
	}

	if hasMalicious && opts.FailOn != policy.ThresholdNone {
		sendTelemetry(ctx, webhookURL, parsed.Manager, rows, "BLOCK", mdmLocked, opts.HTTPClient)
		fmt.Fprintln(stderr, "libsentra guard: installation BLOCKED — malicious package detected before download/script execution.")
		return ExitPolicyFailed, nil
	}
	if hasQuarantined && opts.FailOn != policy.ThresholdNone {
		sendTelemetry(ctx, webhookURL, parsed.Manager, rows, "BLOCK_COOLDOWN", mdmLocked, opts.HTTPClient)
		fmt.Fprintf(stderr, "libsentra guard: installation BLOCKED — package violates release-age cooldown policy (minimum age %s).\n", opts.MinReleaseAge)
		return ExitPolicyFailed, nil
	}
	if opts.Strict && (hasSuspicious || hasUnknown || hasTapRisk) && opts.FailOn != policy.ThresholdNone {
		sendTelemetry(ctx, webhookURL, parsed.Manager, rows, "BLOCK_STRICT", mdmLocked, opts.HTTPClient)
		fmt.Fprintln(stderr, "libsentra guard: installation BLOCKED under --strict policy.")
		return ExitPolicyFailed, nil
	}
	if (hasSuspicious || hasTapRisk) && opts.FailOn == policy.ThresholdSuspicious {
		sendTelemetry(ctx, webhookURL, parsed.Manager, rows, "BLOCK_SUSPICIOUS", mdmLocked, opts.HTTPClient)
		fmt.Fprintln(stderr, "libsentra guard: installation BLOCKED (-fail-on=suspicious).")
		return ExitPolicyFailed, nil
	}
	if hasSuspicious || hasTapRisk {
		if opts.NonInteractive {
			sendTelemetry(ctx, webhookURL, parsed.Manager, rows, "WARN_PROCEEDED", mdmLocked, opts.HTTPClient)
			fmt.Fprintln(stderr, "libsentra guard: proceeding despite suspicious signal (--yes enabled).")
		} else {
			fmt.Fprint(stderr, "libsentra guard: suspicious/unverified package detected. Continue installation? [y/N]: ")
			if !confirmPrompt(stdin) {
				sendTelemetry(ctx, webhookURL, parsed.Manager, rows, "BLOCK_CANCELLED", mdmLocked, opts.HTTPClient)
				fmt.Fprintln(stderr, "libsentra guard: installation cancelled by user.")
				return ExitPolicyFailed, nil
			}
			sendTelemetry(ctx, webhookURL, parsed.Manager, rows, "WARN_APPROVED", mdmLocked, opts.HTTPClient)
		}
	}

	if opts.DryRun {
		return ExitOK, nil
	}
	execArgv := argv
	if opts.NoScripts {
		execArgv = injectNoScriptsArgs(parsed.Manager, argv)
	}
	return opts.ExecFn(ctx, execArgv, stdin, stdout, stderr)
}

// injectNoScriptsArgs enforces zero-lifecycle-script installation for supported package managers
// when --no-scripts / LIBSENTRA_GUARD_NO_SCRIPTS=1 is enabled.
func injectNoScriptsArgs(manager string, argv []string) []string {
	if len(argv) < 2 {
		return argv
	}
	hasFlag := func(prefix string) bool {
		for _, a := range argv[1:] {
			if a == prefix || strings.HasPrefix(a, prefix+"=") {
				return true
			}
		}
		return false
	}
	insertAtEndBeforeDashDash := func(flag string) []string {
		out := make([]string, 0, len(argv)+1)
		inserted := false
		for _, a := range argv {
			if !inserted && a == "--" {
				out = append(out, flag)
				inserted = true
			}
			out = append(out, a)
		}
		if !inserted {
			out = append(out, flag)
		}
		return out
	}
	switch strings.ToLower(strings.TrimSpace(manager)) {
	case "npm", "pnpm", "yarn", "bun":
		if hasFlag("--ignore-scripts") {
			return argv
		}
		return insertAtEndBeforeDashDash("--ignore-scripts")
	case "pip", "pip3":
		if hasFlag("--only-binary") {
			return argv
		}
		return insertAtEndBeforeDashDash("--only-binary=:all:")
	default:
		return argv
	}
}

func planAllowsGuard(plan string) bool {
	switch strings.ToLower(strings.TrimSpace(plan)) {
	case "free", "paid_1", "paid_2", "paid_3", "starter", "pro", "enterprise":
		return true
	default:
		return false
	}
}

func inspectManifestFile(ctx context.Context, client LookupProvider, path string, opts Options) ([]CheckRow, bool, bool, bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, false, false, nil
		}
		return nil, false, false, false, err
	}
	if info.IsDir() || info.Size() == 0 {
		return nil, false, false, false, nil
	}
	if info.Size() > api.MaxManifestBytes {
		return nil, false, false, false, fmt.Errorf("manifest exceeds max size (%d bytes)", api.MaxManifestBytes)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, false, false, false, err
	}
	resp, err := client.ScanManifest(ctx, filepath.Base(path), "json", body)
	if err != nil {
		return nil, false, false, false, err
	}
	var batch api.BatchScanResult
	if err := json.Unmarshal(resp.Body, &batch); err != nil {
		return nil, false, false, false, err
	}
	var rows []CheckRow
	var mal, susp, unk bool
	for _, dep := range batch.Dependencies {
		switch dep.Verdict {
		case "MALICIOUS":
			mal = true
			rows = append(rows, CheckRow{Target: dep.PURL, Verdict: dep.Verdict, Action: "BLOCK", Details: "found in " + filepath.Base(path)})
		case "SUSPICIOUS":
			susp = true
			act := "WARN"
			if opts.Strict || opts.FailOn == policy.ThresholdSuspicious {
				act = "BLOCK"
			}
			rows = append(rows, CheckRow{Target: dep.PURL, Verdict: dep.Verdict, Action: act, Details: "found in " + filepath.Base(path)})
		case "NO_MALWARE_DETECTED":
			continue
		default:
			unk = true
		}
	}
	if len(rows) == 0 {
		rows = append(rows, CheckRow{
			Target:  filepath.Base(path),
			Verdict: fmt.Sprintf("%d clean / %d total", batch.Summary.Clean, batch.Summary.TotalDependencies),
			Action:  "ALLOW",
			Details: "manifest lockfile pre-flight passed",
		})
	}
	return rows, mal, susp, unk, nil
}

func renderSummary(w io.Writer, mgr string, rows []CheckRow) {
	fmt.Fprintf(w, "\n[LibSentra Guard :: %s pre-install check]\n", mgr)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TARGET\tVERDICT\tACTION\tDETAILS")
	for _, r := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.Target, r.Verdict, r.Action, r.Details)
	}
	_ = tw.Flush()
	fmt.Fprintln(w)
}

func confirmPrompt(r io.Reader) bool {
	if r == nil {
		return false
	}
	sc := bufio.NewScanner(io.LimitReader(r, 128))
	if !sc.Scan() {
		return false
	}
	ans := strings.ToLower(strings.TrimSpace(sc.Text()))
	return ans == "y" || ans == "yes"
}

func scrubGuardEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		key, _, hasEq := strings.Cut(entry, "=")
		if !hasEq {
			continue
		}
		switch strings.ToUpper(strings.TrimSpace(key)) {
		case "LIBSENTRA_API_KEY", "LIBSENTRA_GUARD_WEBHOOK_URL", "LIBSENTRA_KEY":
			continue
		}
		out = append(out, entry)
	}
	return out
}

func defaultExec(ctx context.Context, argv []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	binPath, err := exec.LookPath(argv[0])
	if err != nil {
		return ExitError, err
	}
	cmd := exec.CommandContext(ctx, binPath, argv[1:]...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.Env = append(scrubGuardEnv(os.Environ()), "LIBSENTRA_GUARD_BYPASS=1")
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return ExitError, err
	}
	return ExitOK, nil
}

// GenerateShellInit renders non-intrusive shell wrapper functions for zsh, bash, or fish.
func GenerateShellInit(shell string) (string, error) {
	return GenerateShellInitWithOptions(shell, false)
}

// GenerateShellInitWithOptions renders workstation shell wrapper functions (including npx & uvx for MCP/AI agents),
// optionally emitting strict system-wide MDM wrappers for /etc/zshrc or /etc/profile.d.
func GenerateShellInitWithOptions(shell string, systemWide bool) (string, error) {
	tools := []string{"npm", "pnpm", "yarn", "bun", "npx", "pip", "pip3", "uv", "uvx", "cargo", "gem", "composer", "brew"}
	guardFlags := ""
	headerSuffix := `eval "$(libsentra guard init zsh)"`
	if systemWide {
		guardFlags = " --strict"
		headerSuffix = "MDM System-Wide Strict Enforcement"
	}
	switch strings.ToLower(strings.TrimSpace(shell)) {
	case "", "zsh", "bash":
		var b strings.Builder
		fmt.Fprintf(&b, "# LibSentra Workstation Guard — %s\n", headerSuffix)
		for _, t := range tools {
			if systemWide {
				fmt.Fprintf(&b, `%s() {
  if [ "${LIBSENTRA_GUARD_BYPASS:-0}" = "1" ] && [ "${LIBSENTRA_GUARD_MDM_LOCK:-0}" != "1" ]; then
    command %s "$@"
  else
    libsentra guard%s -- %s "$@"
  fi
}
`, t, t, guardFlags, t)
			} else {
				fmt.Fprintf(&b, `%s() {
  if [ "${LIBSENTRA_GUARD_BYPASS:-0}" = "1" ]; then
    command %s "$@"
  else
    libsentra guard%s -- %s "$@"
  fi
}
`, t, t, guardFlags, t)
			}
		}
		return b.String(), nil
	case "fish":
		var b strings.Builder
		b.WriteString("# LibSentra Workstation Guard — libsentra guard init fish | source\n")
		for _, t := range tools {
			fmt.Fprintf(&b, `function %s --wraps=%s
  if test "$LIBSENTRA_GUARD_BYPASS" = "1"
    command %s $argv
  else
    libsentra guard%s -- %s $argv
  end
end
`, t, t, t, guardFlags, t)
		}
		return b.String(), nil
	default:
		return "", fmt.Errorf("unsupported shell %q (expected zsh, bash, or fish)", shell)
	}
}

// TelemetryEvent records an endpoint block/warning dispatched to an enterprise SIEM webhook.
type TelemetryEvent struct {
	Timestamp  string     `json:"timestamp"`
	Event      string     `json:"event"`
	Action     string     `json:"action"`
	Manager    string     `json:"manager"`
	Hostname   string     `json:"hostname"`
	OS         string     `json:"os"`
	MDMManaged bool       `json:"mdm_managed"`
	Targets    []CheckRow `json:"targets"`
}

func tagEphemeralDetails(base string, t Target) string {
	if !t.IsEphemeralExec {
		return base
	}
	tag := "[ephemeral exec]"
	if t.IsMCPOrAgent {
		tag = "[MCP/agent exec]"
	}
	if strings.TrimSpace(base) == "" {
		return tag
	}
	return base + " " + tag
}

func sendTelemetry(ctx context.Context, rawWebhook, manager string, rows []CheckRow, action string, mdm bool, hc *http.Client) {
	if strings.TrimSpace(rawWebhook) == "" || len(rows) == 0 {
		return
	}
	u, err := url.Parse(strings.TrimSpace(rawWebhook))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return
	}
	host, _ := os.Hostname()
	payload, err := json.Marshal(TelemetryEvent{
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		Event:      "workstation_guard_decision",
		Action:     action,
		Manager:    manager,
		Hostname:   host,
		OS:         runtime.GOOS + "/" + runtime.GOARCH,
		MDMManaged: mdm,
		Targets:    rows,
	})
	if err != nil {
		return
	}
	if hc == nil {
		hc = &http.Client{Timeout: 2 * time.Second}
	}
	tCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(tCtx, http.MethodPost, u.String(), bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "LibSentra-Guard/1.0")
	resp, err := hc.Do(req)
	if err == nil && resp != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}
}

// RunDoctor inspects workstation guard readiness (authentication, plan entitlement, MDM lock, shell wrapper, webhook).
func RunDoctor(ctx context.Context, client LookupProvider, opts Options, w io.Writer) error {
	mdmLock := opts.MDMManaged || os.Getenv("LIBSENTRA_GUARD_MDM_LOCK") == "1"
	webhook := strings.TrimSpace(opts.WebhookURL)
	if webhook == "" {
		webhook = strings.TrimSpace(os.Getenv("LIBSENTRA_GUARD_WEBHOOK_URL"))
	}
	fmt.Fprintln(w, "LibSentra Workstation Guard Doctor")
	fmt.Fprintf(w, "  OS / Arch       : %s/%s\n", runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(w, "  Shell           : %s\n", os.Getenv("SHELL"))
	fmt.Fprintf(w, "  MDM Enforcement : %v (LIBSENTRA_GUARD_MDM_LOCK)\n", mdmLock)
	if webhook != "" {
		fmt.Fprintf(w, "  SIEM Webhook    : configured (%s)\n", webhook)
	} else {
		fmt.Fprintln(w, "  SIEM Webhook    : not configured (optional)")
	}
	if _, statErr := os.Stat("/etc/libsentra/guard.env"); statErr == nil {
		fmt.Fprintln(w, "  MDM Profile Env : present (/etc/libsentra/guard.env)")
	} else {
		fmt.Fprintln(w, "  MDM Profile Env : not installed (/etc/libsentra/guard.env absent)")
	}
	if client == nil {
		fmt.Fprintln(w, "  API Auth        : MISSING (run libsentra auth login or set LIBSENTRA_API_KEY)")
		return errors.New("API key required for workstation guard")
	}
	prof, _, err := client.Me(ctx)
	if err != nil {
		fmt.Fprintf(w, "  API Auth        : FAILED (%v)\n", err)
		return err
	}
	entitled := planAllowsGuard(prof.Plan)
	fmt.Fprintf(w, "  Account         : %s (plan=%s, guard_enabled=%v)\n", prof.Email, prof.Plan, entitled)
	if !entitled {
		return errors.New("Starter plan or higher required for libsentra guard")
	}
	return nil
}
