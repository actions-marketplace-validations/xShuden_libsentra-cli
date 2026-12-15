package guard

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/tabwriter"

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
	ReportBaseURL       string
	Resolver            *Resolver
	ExecFn              ExecFunc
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

	if os.Getenv("LIBSENTRA_GUARD_BYPASS") == "1" {
		if opts.DryRun {
			return ExitOK, nil
		}
		return opts.ExecFn(ctx, argv, stdin, stdout, stderr)
	}

	parsed := ParseCommand(argv)
	if !parsed.IsInstall || (len(parsed.Targets) == 0 && len(parsed.ManifestFiles) == 0) {
		if opts.DryRun {
			return ExitOK, nil
		}
		return opts.ExecFn(ctx, argv, stdin, stdout, stderr)
	}

	if client == nil {
		return ExitError, errors.New("LibSentra API client required for libsentra guard (Starter plan or higher)")
	}
	prof, _, mErr := client.Me(ctx)
	if mErr != nil {
		return ExitError, mErr
	}
	if !planAllowsGuard(prof.Plan) {
		return ExitError, &api.APIError{
			StatusCode: 403,
			Message:    "Workstation install guard requires Starter plan or higher (upgrade at https://libsentra.com/account)",
		}
	}

	var (
		rows          []CheckRow
		hasMalicious  bool
		hasSuspicious bool
		hasUnknown    bool
		hasTapRisk    bool
	)

	for _, t := range parsed.Targets {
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
		rows = append(rows, CheckRow{
			Target:  purlStr,
			Verdict: verdictName,
			Action:  action,
			Details: details,
		})
	}

	if len(parsed.ManifestFiles) > 0 && client != nil {
		for _, mf := range parsed.ManifestFiles {
			mRows, mMal, mSusp, mUnk, mErr := inspectManifestFile(ctx, client, mf, opts)
			if mErr != nil {
				fmt.Fprintf(stderr, "libsentra guard: skipping manifest %q: %v\n", mf, mErr)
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
		fmt.Fprintln(stderr, "libsentra guard: installation BLOCKED — malicious package detected before download/script execution.")
		return ExitPolicyFailed, nil
	}
	if opts.Strict && (hasSuspicious || hasUnknown || hasTapRisk) && opts.FailOn != policy.ThresholdNone {
		fmt.Fprintln(stderr, "libsentra guard: installation BLOCKED under --strict policy.")
		return ExitPolicyFailed, nil
	}
	if (hasSuspicious || hasTapRisk) && opts.FailOn == policy.ThresholdSuspicious {
		fmt.Fprintln(stderr, "libsentra guard: installation BLOCKED (-fail-on=suspicious).")
		return ExitPolicyFailed, nil
	}
	if hasSuspicious || hasTapRisk {
		if opts.NonInteractive {
			fmt.Fprintln(stderr, "libsentra guard: proceeding despite suspicious signal (--yes enabled).")
		} else {
			fmt.Fprint(stderr, "libsentra guard: suspicious/unverified package detected. Continue installation? [y/N]: ")
			if !confirmPrompt(stdin) {
				fmt.Fprintln(stderr, "libsentra guard: installation cancelled by user.")
				return ExitPolicyFailed, nil
			}
		}
	}

	if opts.DryRun {
		return ExitOK, nil
	}
	return opts.ExecFn(ctx, argv, stdin, stdout, stderr)
}

func planAllowsGuard(plan string) bool {
	switch strings.ToLower(strings.TrimSpace(plan)) {
	case "paid_1", "paid_2", "paid_3", "starter", "pro", "enterprise":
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
	if info.IsDir() || info.Size() == 0 || info.Size() > api.MaxManifestBytes {
		return nil, false, false, false, nil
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

func defaultExec(ctx context.Context, argv []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	binPath, err := exec.LookPath(argv[0])
	if err != nil {
		return ExitError, err
	}
	cmd := exec.CommandContext(ctx, binPath, argv[1:]...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.Env = append(os.Environ(), "LIBSENTRA_GUARD_BYPASS=1")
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
	tools := []string{"npm", "pnpm", "yarn", "bun", "pip", "pip3", "uv", "cargo", "gem", "composer", "brew"}
	switch strings.ToLower(strings.TrimSpace(shell)) {
	case "", "zsh", "bash":
		var b strings.Builder
		b.WriteString("# LibSentra Workstation Guard — eval \"$(libsentra guard init zsh)\"\n")
		for _, t := range tools {
			fmt.Fprintf(&b, `%s() {
  if [ "${LIBSENTRA_GUARD_BYPASS:-0}" = "1" ]; then
    command %s "$@"
  else
    libsentra guard -- %s "$@"
  fi
}
`, t, t, t)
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
    libsentra guard -- %s $argv
  end
end
`, t, t, t, t)
		}
		return b.String(), nil
	default:
		return "", fmt.Errorf("unsupported shell %q (expected zsh, bash, or fish)", shell)
	}
}
