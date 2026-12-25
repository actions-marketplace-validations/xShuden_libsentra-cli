// Package cli implements the LibSentra command-line interface, configuration loading, and exit-code policy.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/xShuden/libsentra-cli/internal/api"
	"github.com/xShuden/libsentra-cli/internal/container"
	"github.com/xShuden/libsentra-cli/internal/discover"
	"github.com/xShuden/libsentra-cli/internal/mcp"
	"github.com/xShuden/libsentra-cli/internal/output"
	"github.com/xShuden/libsentra-cli/internal/policy"
)

const (
	ExitOK           = 0
	ExitError        = 1
	ExitUsage        = 2
	ExitPolicyFailed = 3
	ExitAuthOrQuota  = 4
)

// BuildInfo carries build-time version metadata.
type BuildInfo struct {
	Version string
	Commit  string
	Date    string
}

type projectConfig struct {
	FailOn             string   `json:"fail_on,omitempty"`
	ExcludePaths       []string `json:"exclude_paths,omitempty"`
	IgnorePURLs        []string `json:"ignore_purls,omitempty"`
	MinReleaseAgeHours int      `json:"min_release_age_hours,omitempty"`
	NoScripts          bool     `json:"no_scripts,omitempty"`
}

type runtimeOpts struct {
	build              BuildInfo
	apiURL             string
	apiKey             string
	failOn             policy.Threshold
	format             output.Format
	outPath            string
	configPath         string
	allowExternalPaths bool
	allowPrivateAPI    bool
	project            projectConfig
	ignore             policy.IgnoreSet
	trackSnapshot      string
	projectName        string
	client             *api.Client
	stdin              io.Reader
	stdout             io.Writer
	stderr             io.Writer
}

var errUsage = errors.New("usage error")
var errPolicyFailed = errors.New("policy gate failed")

// Run executes the CLI command pipeline and returns a POSIX exit code.
func Run(argv []string, build BuildInfo, stdin io.Reader, stdout, stderr io.Writer) int {
	return runWithFactory(argv, build, stdin, stdout, stderr, nil)
}

type clientFactory func(baseURL, apiKey, version string) (*api.Client, error)

func runWithFactory(argv []string, build BuildInfo, stdin io.Reader, stdout, stderr io.Writer, factory clientFactory) int {
	rootFS := flag.NewFlagSet("libsentra", flag.ContinueOnError)
	rootFS.SetOutput(stderr)
	flagAPI := rootFS.String("api", "", "LibSentra API base URL")
	flagKey := rootFS.String("key", "", "LibSentra API key (prefer LIBSENTRA_API_KEY; visible in ps if passed via CLI)")
	flagFailOn := rootFS.String("fail-on", "", "Policy gate threshold: malicious, suspicious, or none")
	flagFormat := rootFS.String("format", "", "Output format: table, json, sarif, cyclonedx, stix, spdx, openvex, or markdown")
	flagOut := rootFS.String("out", "", "Write rendered output to file")
	flagConfig := rootFS.String("config", ".libsentra.json", "Optional project config JSON path")
	flagIgnoreRepoConfig := rootFS.Bool("ignore-repo-config", false, "Ignore repository .libsentra.json exclusions/ignores (recommended in fork-PR CI gates)")
	flagAllowExternal := rootFS.Bool("allow-external-paths", false, "Allow reading/writing paths outside the current working directory")
	flagAllowPrivate := rootFS.Bool("allow-private-api", false, "Allow private/internal HTTPS API hosts")
	flagHelp := rootFS.Bool("help", false, "Show usage")
	flagH := rootFS.Bool("h", false, "Show usage")

	if err := rootFS.Parse(argv); err != nil {
		return ExitUsage
	}
	if *flagHelp || *flagH {
		printUsage(stdout)
		return ExitOK
	}

	args := rootFS.Args()
	if len(args) == 0 {
		printUsage(stderr)
		return ExitUsage
	}

	sub := strings.ToLower(strings.TrimSpace(args[0]))
	if sub == "help" {
		printUsage(stdout)
		return ExitOK
	}
	if sub == "version" {
		v := build.Version
		if v == "" {
			v = "dev"
		}
		fmt.Fprintf(stdout, "libsentra %s (commit %s, built %s)\n", v, fallbackStr(build.Commit, "none"), fallbackStr(build.Date, "unknown"))
		return ExitOK
	}

	var (
		proj projectConfig
		err  error
	)
	if !*flagIgnoreRepoConfig {
		proj, err = loadProjectConfig(*flagConfig, *flagAllowExternal)
		if err != nil {
			fmt.Fprintf(stderr, "error: load config %q: %v\n", *flagConfig, err)
			return ExitUsage
		}
	}

	creds, legacyPlaintext, credErr := loadCredentials()
	if credErr != nil && !errors.Is(credErr, os.ErrNotExist) {
		fmt.Fprintf(stderr, "warning: could not read stored credentials (%v); use --key or LIBSENTRA_API_KEY\n", credErr)
	} else if legacyPlaintext {
		fmt.Fprintln(stderr, "warning: stored credentials use legacy plaintext format; re-run `libsentra auth login` to encrypt")
	}

	resolvedURL := firstNonEmpty(*flagAPI, os.Getenv("LIBSENTRA_API_URL"), creds.APIURL, api.DefaultBaseURL)
	resolvedKey := firstNonEmpty(*flagKey, os.Getenv("LIBSENTRA_API_KEY"), creds.APIKey)

	if err := checkAllowedAPIOrigin(resolvedURL, resolvedKey, os.Getenv("LIBSENTRA_ALLOWED_API_HOSTS"), stderr); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}

	// SAST #6: Do not allow untrusted repository .libsentra.json to silently disable or downgrade fail_on.
	// Only permit repo fail_on if it is strictly stricter than the default MALICIOUS threshold (i.e. suspicious).
	repoFailOn := ""
	if strings.EqualFold(strings.TrimSpace(proj.FailOn), string(policy.ThresholdSuspicious)) {
		repoFailOn = strings.TrimSpace(proj.FailOn)
	}
	failRaw := firstNonEmpty(*flagFailOn, os.Getenv("LIBSENTRA_FAIL_ON"), repoFailOn, string(policy.ThresholdMalicious))
	threshold, err := policy.ParseThreshold(failRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}
	if !*flagIgnoreRepoConfig && threshold != policy.ThresholdNone && (len(proj.ExcludePaths) > 0 || len(proj.IgnorePURLs) > 0) {
		fmt.Fprintf(stderr, "warning: repo config %q active (exclude_paths=%d, ignore_purls=%d); pass --ignore-repo-config in untrusted fork-PR gates\n",
			*flagConfig, len(proj.ExcludePaths), len(proj.IgnorePURLs))
	}

	fmtRaw := firstNonEmpty(*flagFormat, os.Getenv("LIBSENTRA_FORMAT"), string(output.FormatTable))
	format, err := output.ParseFormat(fmtRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}

	allowPrivate := *flagAllowPrivate
	effectiveFactory := factory
	if effectiveFactory == nil {
		effectiveFactory = func(u, k, ver string) (*api.Client, error) {
			return api.NewClient(u, k, ver, api.WithAllowPrivateAPI(allowPrivate))
		}
	}
	client, err := effectiveFactory(resolvedURL, resolvedKey, build.Version)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}

	opts := &runtimeOpts{
		build:              build,
		apiURL:             resolvedURL,
		apiKey:             resolvedKey,
		failOn:             threshold,
		format:             format,
		outPath:            strings.TrimSpace(*flagOut),
		configPath:         *flagConfig,
		allowExternalPaths: *flagAllowExternal,
		allowPrivateAPI:    allowPrivate,
		project:            proj,
		ignore:             policy.NewIgnoreSet(proj.IgnorePURLs),
		client:             client,
		stdin:              stdin,
		stdout:             stdout,
		stderr:             stderr,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	err = dispatch(ctx, opts, sub, args[1:], effectiveFactory)
	if err == nil {
		return ExitOK
	}
	if errors.Is(err, errUsage) {
		if err != errUsage {
			msg := strings.TrimPrefix(err.Error(), errUsage.Error()+": ")
			fmt.Fprintf(stderr, "error: %s\n", msg)
		}
		return ExitUsage
	}
	if errors.Is(err, errPolicyFailed) {
		fmt.Fprintf(stderr, "policy gate failed (-fail-on=%s)\n", opts.failOn)
		return ExitPolicyFailed
	}
	var exitCodeErr cmdExitError
	if errors.As(err, &exitCodeErr) {
		if exitCodeErr.err != nil {
			fmt.Fprintf(stderr, "error: %v\n", exitCodeErr.err)
		}
		return exitCodeErr.code
	}
	var apiErr *api.APIError
	if errors.As(err, &apiErr) {
		fmt.Fprintf(stderr, "error: %v\n", apiErr)
		if apiErr.RateLimit.Present && apiErr.StatusCode == 429 {
			fmt.Fprintf(stderr, "daily quota reached (%d/%d remaining; resets at unix %d)\n",
				apiErr.RateLimit.Remaining, apiErr.RateLimit.Limit, apiErr.RateLimit.ResetUnix)
		}
		if apiErr.IsAuthOrQuota() {
			return ExitAuthOrQuota
		}
		return ExitError
	}
	fmt.Fprintf(stderr, "error: %v\n", err)
	return ExitError
}

func dispatch(ctx context.Context, opts *runtimeOpts, sub string, args []string, factory clientFactory) error {
	switch sub {
	case "auth":
		return runAuth(ctx, opts, args, factory)
	case "scan":
		return runScan(ctx, opts, args, factory)
	case "scan-image":
		return runScanImage(ctx, opts, args, factory)
	case "ci-comment":
		return runCIComment(ctx, opts, args, factory)
	case "sbom":
		return runSBOM(ctx, opts, args, factory)
	case "manifest":
		return runManifestAlias(ctx, opts, args, factory)
	case "lookup":
		return runLookup(ctx, opts, args, factory)
	case "diff":
		return runDiff(ctx, opts, args, factory)
	case "upload":
		return runUpload(ctx, opts, args, factory)
	case "watchlist":
		return runWatchlist(ctx, opts, args, factory)
	case "guard":
		return runGuard(ctx, opts, args, factory)
	case "audit":
		return runAudit(ctx, opts, args, factory)
	case "setup":
		return runSetup(ctx, opts, args)
	case "mcp":
		return runMCP(opts, args, factory)
	default:
		printUsage(opts.stderr)
		return errUsage
	}
}

func attachCommonFlags(fs *flag.FlagSet, opts *runtimeOpts) (apiFlag, keyFlag, failFlag, fmtFlag, outFlag *string) {
	apiFlag = fs.String("api", opts.apiURL, "LibSentra API base URL")
	keyFlag = fs.String("key", "", "LibSentra API key (prefer LIBSENTRA_API_KEY; visible in ps if passed via CLI)")
	failFlag = fs.String("fail-on", string(opts.failOn), "Policy gate: malicious, suspicious, or none")
	fmtFlag = fs.String("format", string(opts.format), "Output format: table, json, sarif, cyclonedx, stix, spdx, openvex, or markdown")
	outFlag = fs.String("out", opts.outPath, "Write output to file")
	return
}

func applyCommonFlags(opts *runtimeOpts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag *string, factory clientFactory) error {
	newThreshold, err := policy.ParseThreshold(*failFlag)
	if err != nil {
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	newFormat, err := output.ParseFormat(*fmtFlag)
	if err != nil {
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	opts.failOn = newThreshold
	opts.format = newFormat
	opts.outPath = strings.TrimSpace(*outFlag)

	newURL := strings.TrimSpace(*apiFlag)
	newKey := strings.TrimSpace(*keyFlag)
	effectiveKey := opts.apiKey
	if newKey != "" {
		effectiveKey = newKey
	}
	if newURL != opts.apiURL || effectiveKey != opts.apiKey {
		if err := checkAllowedAPIOrigin(newURL, effectiveKey, os.Getenv("LIBSENTRA_ALLOWED_API_HOSTS"), opts.stderr); err != nil {
			return fmt.Errorf("%w: %v", errUsage, err)
		}
		cli, err := factory(newURL, effectiveKey, opts.build.Version)
		if err != nil {
			return fmt.Errorf("%w: %v", errUsage, err)
		}
		opts.apiURL = newURL
		opts.apiKey = effectiveKey
		opts.client = cli
	}
	return nil
}

func runAuth(ctx context.Context, opts *runtimeOpts, args []string, factory clientFactory) error {
	if len(args) == 0 {
		fmt.Fprintln(opts.stderr, "usage: libsentra auth <login|status|logout>")
		return errUsage
	}
	action := strings.ToLower(strings.TrimSpace(args[0]))
	fs := flag.NewFlagSet("auth "+action, flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)
	keyStdin := fs.Bool("key-stdin", false, "Read API key from stdin")
	if err := fs.Parse(args[1:]); err != nil {
		return errUsage
	}
	if err := applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory); err != nil {
		return err
	}

	switch action {
	case "login":
		token := strings.TrimSpace(opts.apiKey)
		if *keyStdin && opts.stdin != nil {
			raw, err := io.ReadAll(io.LimitReader(opts.stdin, 1024))
			if err != nil {
				return fmt.Errorf("read API key from stdin: %w", err)
			}
			token = strings.TrimSpace(string(raw))
		} else if token == "" && opts.stdin != nil {
			fmt.Fprint(opts.stderr, "Enter LibSentra API key (ls_live_...): ")
			line, readErr := readSecretLine(opts.stdin, opts.stderr)
			if readErr != nil {
				return fmt.Errorf("read API key: %w", readErr)
			}
			token = strings.TrimSpace(line)
		}
		if token == "" {
			return fmt.Errorf("%w: API key is required (pass --key or LIBSENTRA_API_KEY)", errUsage)
		}
		verifyClient, err := factory(opts.apiURL, token, opts.build.Version)
		if err != nil {
			return fmt.Errorf("%w: %v", errUsage, err)
		}
		prof, meta, err := verifyClient.Me(ctx)
		if err != nil {
			return err
		}
		path, err := saveCredentials(credentialsFile{
			APIKey:    token,
			APIURL:    opts.apiURL,
			Email:     prof.Email,
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		})
		if err != nil {
			return fmt.Errorf("save credentials: %w", err)
		}
		if opts.format == output.FormatJSON {
			return emitToOutput(opts, func(w io.Writer) error {
				return output.WriteRawJSON(w, meta.Body)
			})
		}
		return emitToOutput(opts, func(w io.Writer) error {
			if err := output.RenderAccountProfile(w, prof, opts.format, meta.Body, meta.RateLimit); err != nil {
				return err
			}
			fmt.Fprintf(w, "Saved credentials to %s\n", path)
			return nil
		})
	case "status":
		if err := requireKey(opts); err != nil {
			return err
		}
		prof, meta, err := opts.client.Me(ctx)
		if err != nil {
			return err
		}
		return emitToOutput(opts, func(w io.Writer) error {
			return output.RenderAccountProfile(w, prof, opts.format, meta.Body, meta.RateLimit)
		})
	case "logout":
		if opts.client != nil && opts.apiKey != "" {
			_ = opts.client.Logout(ctx)
		}
		dir, err := credentialsDir()
		if err != nil {
			return err
		}
		p := filepath.Join(dir, "credentials.json")
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		_ = os.Remove(localKeyPath(dir))
		fmt.Fprintf(opts.stdout, "Removed stored credentials (%s). Note: API keys remain active until revoked at https://libsentra.com/account\n", p)
		return nil
	default:
		fmt.Fprintln(opts.stderr, "usage: libsentra auth <login|status|logout>")
		return errUsage
	}
}

func runLookup(ctx context.Context, opts *runtimeOpts, args []string, factory clientFactory) error {
	fs := flag.NewFlagSet("lookup", flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if err := applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(opts.stderr, "usage: libsentra lookup [flags] <purl>")
		return errUsage
	}
	if err := requireKey(opts); err != nil {
		return err
	}
	if opts.format == output.FormatSTIX {
		stixResp, err := opts.client.LookupSTIX(ctx, fs.Arg(0))
		if err != nil {
			return err
		}
		merged, err := output.MergeSTIX([][]byte{stixResp.Body})
		if err != nil {
			return err
		}
		if err := emitToOutput(opts, func(w io.Writer) error {
			_, wErr := w.Write(merged)
			return wErr
		}); err != nil {
			return err
		}
		if policy.CheckSTIX(stixResp.Body, opts.failOn, opts.ignore) {
			return errPolicyFailed
		}
		return nil
	}
	res, meta, err := opts.client.Lookup(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	if err := emitToOutput(opts, func(w io.Writer) error {
		return output.RenderPackageReportWithCampaign(w, res.Status, res.PURL, res.QueuedForBacklog, res.Report, res.Campaign, opts.format, meta.Body, meta.RateLimit)
	}); err != nil {
		return err
	}
	if policy.CheckLookup(res, opts.failOn, opts.ignore) {
		return errPolicyFailed
	}
	return nil
}

func runManifestAlias(ctx context.Context, opts *runtimeOpts, args []string, factory clientFactory) error {
	fs := flag.NewFlagSet("manifest", flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if err := applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory); err != nil {
		return err
	}
	if err := requireKey(opts); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(opts.stderr, "usage: libsentra manifest [flags] <manifest-file>")
		return errUsage
	}
	return scanFiles(ctx, opts, "", []string{fs.Arg(0)})
}

func runScan(ctx context.Context, opts *runtimeOpts, args []string, factory clientFactory) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)
	dirFlag := fs.String("dir", "", "Scan all supported manifests in directory")
	trackFlag := fs.String("track", "", "Track SBOM snapshot for retroactive alerting (true|false)")
	projFlag := fs.String("project", "", "Project label attached to tracked SBOM snapshot")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if err := applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory); err != nil {
		return err
	}
	if err := requireKey(opts); err != nil {
		return err
	}
	opts.trackSnapshot = strings.TrimSpace(*trackFlag)
	opts.projectName = strings.TrimSpace(*projFlag)

	target := strings.TrimSpace(*dirFlag)
	if fs.NArg() > 1 {
		fmt.Fprintln(opts.stderr, "usage: libsentra scan [flags] [purl|manifest-file|directory]")
		return errUsage
	}
	if fs.NArg() == 1 {
		target = strings.TrimSpace(fs.Arg(0))
	}
	if target == "" {
		target = "."
	}

	if strings.HasPrefix(strings.ToLower(target), "pkg:") {
		if opts.format == output.FormatSTIX {
			if _, _, err := opts.client.Scan(ctx, target); err != nil {
				return err
			}
			stixResp, err := opts.client.LookupSTIX(ctx, target)
			if err != nil {
				return err
			}
			merged, err := output.MergeSTIX([][]byte{stixResp.Body})
			if err != nil {
				return err
			}
			if err := emitToOutput(opts, func(w io.Writer) error {
				_, wErr := w.Write(merged)
				return wErr
			}); err != nil {
				return err
			}
			if policy.CheckSTIX(stixResp.Body, opts.failOn, opts.ignore) {
				return errPolicyFailed
			}
			return nil
		}
		rep, meta, err := opts.client.Scan(ctx, target)
		if err != nil {
			return err
		}
		if rep.PURL == "" {
			rep.PURL = target
		}
		if err := emitToOutput(opts, func(w io.Writer) error {
			return output.RenderPackageReport(w, "analyzed", rep.PURL, false, &rep, opts.format, meta.Body, meta.RateLimit)
		}); err != nil {
			return err
		}
		if policy.CheckPackageReport(&rep, opts.failOn, opts.ignore) {
			return errPolicyFailed
		}
		return nil
	}

	info, err := os.Lstat(target)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink scan target %q", target)
	}
	if !info.IsDir() {
		return scanFiles(ctx, opts, "", []string{target})
	}
	safeDir, err := resolveSafeWorkspaceDir(target, opts.allowExternalPaths)
	if err != nil {
		return err
	}
	files, err := discover.FindManifests(safeDir, opts.project.ExcludePaths)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no supported dependency manifests found under %s", target)
	}
	return scanFiles(ctx, opts, safeDir, files)
}

func scanFiles(ctx context.Context, opts *runtimeOpts, baseDir string, files []string) error {
	if err := requireKey(opts); err != nil {
		return err
	}

	const maxAggregateBatchBytes = 64 << 20
	var (
		sarifDocs      [][]byte
		cdxDocs        [][]byte
		stixDocs       [][]byte
		spdxDocs       [][]byte
		vexDocs        [][]byte
		items          []output.BatchReportItem
		aggregateBytes int
		lastRL         api.RateLimit
		violated       bool
	)

	apiFormat := batchAPIFormat(opts.format)

	for _, relOrPath := range files {
		fullPath := relOrPath
		displayPath := relOrPath
		if baseDir != "" {
			fullPath = filepath.Join(baseDir, filepath.FromSlash(relOrPath))
		} else {
			displayPath = filepath.Base(relOrPath)
		}

		safePath, err := resolveSafeInputPath(fullPath, opts.allowExternalPaths)
		if err != nil {
			return fmt.Errorf("validate %s: %w", displayPath, err)
		}
		raw, err := readBoundedFile(safePath, api.MaxManifestBytes)
		if err != nil {
			return fmt.Errorf("read %s: %w", displayPath, err)
		}
		resp, err := opts.client.ScanManifestWithOptions(ctx, displayPath, apiFormat, opts.trackSnapshot, opts.projectName, raw)
		if err != nil {
			return err
		}
		if resp.RateLimit.Present {
			lastRL = resp.RateLimit
		}
		aggregateBytes += len(resp.Body)
		if aggregateBytes > maxAggregateBatchBytes {
			return fmt.Errorf("aggregate scan response size exceeded %d byte limit", maxAggregateBatchBytes)
		}

		if opts.format == output.FormatSARIF {
			sarifDocs = append(sarifDocs, resp.Body)
			if policy.CheckSARIF(resp.Body, opts.failOn, opts.ignore) {
				violated = true
			}
			continue
		}
		if opts.format == output.FormatCycloneDX {
			cdxDocs = append(cdxDocs, resp.Body)
			if policy.CheckCycloneDX(resp.Body, opts.failOn, opts.ignore) {
				violated = true
			}
			continue
		}
		if opts.format == output.FormatSTIX {
			stixDocs = append(stixDocs, resp.Body)
			if policy.CheckSTIX(resp.Body, opts.failOn, opts.ignore) {
				violated = true
			}
			continue
		}
		if opts.format == output.FormatSPDX {
			spdxDocs = append(spdxDocs, resp.Body)
			if policy.CheckSPDX3(resp.Body, opts.failOn, opts.ignore) {
				violated = true
			}
			continue
		}
		if opts.format == output.FormatOpenVEX {
			vexDocs = append(vexDocs, resp.Body)
			if policy.CheckOpenVEX(resp.Body, opts.failOn, opts.ignore) {
				violated = true
			}
			continue
		}

		var parsed api.BatchScanResult
		if err := json.Unmarshal(resp.Body, &parsed); err != nil {
			return fmt.Errorf("decode batch response for %s: %w", displayPath, err)
		}
		items = append(items, output.BatchReportItem{
			Path:   displayPath,
			Result: parsed,
			Raw:    resp.Body,
		})
		if policy.CheckBatch(parsed, opts.failOn, opts.ignore) {
			violated = true
		}
	}

	switch opts.format {
	case output.FormatSARIF:
		merged, err := output.MergeSARIF(sarifDocs)
		if err != nil {
			return err
		}
		if err := emitToOutput(opts, func(w io.Writer) error {
			_, wErr := w.Write(merged)
			return wErr
		}); err != nil {
			return err
		}
	case output.FormatCycloneDX:
		merged, err := output.MergeCycloneDX(cdxDocs)
		if err != nil {
			return err
		}
		if err := emitToOutput(opts, func(w io.Writer) error {
			_, wErr := w.Write(merged)
			return wErr
		}); err != nil {
			return err
		}
	case output.FormatSTIX:
		merged, err := output.MergeSTIX(stixDocs)
		if err != nil {
			return err
		}
		if err := emitToOutput(opts, func(w io.Writer) error {
			_, wErr := w.Write(merged)
			return wErr
		}); err != nil {
			return err
		}
	case output.FormatSPDX:
		merged, err := output.MergeSPDX3(spdxDocs)
		if err != nil {
			return err
		}
		if err := emitToOutput(opts, func(w io.Writer) error {
			_, wErr := w.Write(merged)
			return wErr
		}); err != nil {
			return err
		}
	case output.FormatOpenVEX:
		merged, err := output.MergeOpenVEX(vexDocs)
		if err != nil {
			return err
		}
		if err := emitToOutput(opts, func(w io.Writer) error {
			_, wErr := w.Write(merged)
			return wErr
		}); err != nil {
			return err
		}
	default:
		if err := emitToOutput(opts, func(w io.Writer) error {
			return output.RenderBatchReports(w, items, opts.format, lastRL)
		}); err != nil {
			return err
		}
	}

	if violated {
		return errPolicyFailed
	}
	return nil
}

func runDiff(ctx context.Context, opts *runtimeOpts, args []string, factory clientFactory) error {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)
	failOnEscalation := fs.Bool("fail-on-escalation", false, "Exit non-zero if target version escalated in severity")
	failOnPolicy := fs.Bool("fail-on-policy", false, "Exit non-zero when semantic diff policy triggers BLOCK (or REVIEW under --fail-on suspicious)")
	diffPolicy := fs.String("policy", "standard", "Semantic diff policy profile: standard or strict")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if err := applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(opts.stderr, "usage: libsentra diff [flags] <from-purl> <to-purl>")
		return errUsage
	}
	if err := requireKey(opts); err != nil {
		return err
	}
	res, meta, err := opts.client.DiffWithPolicy(ctx, fs.Arg(0), fs.Arg(1), strings.TrimSpace(*diffPolicy))
	if err != nil {
		return err
	}
	if err := emitToOutput(opts, func(w io.Writer) error {
		return output.RenderDiff(w, res, opts.format, meta.Body, meta.RateLimit)
	}); err != nil {
		return err
	}
	if policy.CheckDiff(res, *failOnEscalation, opts.failOn, opts.ignore) {
		return errPolicyFailed
	}
	if *failOnPolicy && !opts.ignore.Contains(res.ToPURL) {
		act := strings.ToUpper(strings.TrimSpace(res.SemanticPolicyAction))
		if act == "BLOCK" || (act == "REVIEW" && opts.failOn == policy.ThresholdSuspicious) {
			return errPolicyFailed
		}
	}
	return nil
}

func runUpload(ctx context.Context, opts *runtimeOpts, args []string, factory clientFactory) error {
	fs := flag.NewFlagSet("upload", flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)
	nameFlag := fs.String("name", "", "Package name (defaults to private-pkg)")
	verFlag := fs.String("version", "", "Package version (defaults to 0.0.0)")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if err := applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory); err != nil {
		return err
	}
	if fs.NArg() < 2 || fs.NArg() > 4 {
		fmt.Fprintln(opts.stderr, "usage: libsentra upload [flags] <npm|pypi|maven|gem|golang|nuget|cargo|composer|pub> <archive-file> [name] [version]")
		return errUsage
	}
	if err := requireKey(opts); err != nil {
		return err
	}
	eco, ok := normalizeEcosystem(fs.Arg(0))
	if !ok {
		return fmt.Errorf("%w: ecosystem must be npm, pypi, maven, gem, golang, nuget, cargo, composer, or pub", errUsage)
	}

	pkgName := strings.TrimSpace(*nameFlag)
	if pkgName == "" && fs.NArg() >= 3 {
		pkgName = strings.TrimSpace(fs.Arg(2))
	}
	if pkgName == "" {
		pkgName = "private-pkg"
	}

	pkgVer := strings.TrimSpace(*verFlag)
	if pkgVer == "" && fs.NArg() >= 4 {
		pkgVer = strings.TrimSpace(fs.Arg(3))
	}
	if pkgVer == "" {
		pkgVer = "0.0.0"
	}

	safePath, err := resolveSafeInputPath(fs.Arg(1), opts.allowExternalPaths)
	if err != nil {
		return err
	}
	data, err := readBoundedFile(safePath, api.MaxArchiveBytes)
	if err != nil {
		return err
	}

	rep, meta, err := opts.client.UploadArchive(ctx, eco, pkgName, pkgVer, filepath.Base(safePath), bytes.NewReader(data))
	if err != nil {
		return err
	}
	if rep.PURL == "" {
		rep.PURL = fmt.Sprintf("pkg:%s/%s@%s", eco, pkgName, pkgVer)
	}
	if err := emitToOutput(opts, func(w io.Writer) error {
		return output.RenderPackageReport(w, "analyzed", rep.PURL, false, &rep, opts.format, meta.Body, meta.RateLimit)
	}); err != nil {
		return err
	}
	if policy.CheckPackageReport(&rep, opts.failOn, opts.ignore) {
		return errPolicyFailed
	}
	return nil
}

func runWatchlist(ctx context.Context, opts *runtimeOpts, args []string, factory clientFactory) error {
	if len(args) == 0 {
		fmt.Fprintln(opts.stderr, "usage: libsentra watchlist <list|add|delete|alerts>")
		return errUsage
	}
	action := strings.ToLower(strings.TrimSpace(args[0]))
	fs := flag.NewFlagSet("watchlist "+action, flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)
	if err := fs.Parse(args[1:]); err != nil {
		return errUsage
	}
	if err := applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory); err != nil {
		return err
	}
	if err := requireKey(opts); err != nil {
		return err
	}

	var (
		resp api.Response
		err  error
	)
	switch action {
	case "list":
		resp, err = opts.client.WatchlistsList(ctx)
	case "add":
		if fs.NArg() != 3 {
			fmt.Fprintln(opts.stderr, "usage: libsentra watchlist add <npm|pypi|maven|gem|golang|nuget|cargo|composer|pub> <package> <https-webhook-url>")
			return errUsage
		}
		eco, ok := normalizeEcosystem(fs.Arg(0))
		if !ok {
			return fmt.Errorf("%w: ecosystem must be npm, pypi, maven, gem, golang, nuget, cargo, composer, or pub", errUsage)
		}
		if _, wErr := api.ValidateWebhookURL(fs.Arg(2)); wErr != nil {
			return fmt.Errorf("%w: %v", errUsage, wErr)
		}
		resp, err = opts.client.WatchlistAdd(ctx, eco, fs.Arg(1), fs.Arg(2))
	case "delete":
		if fs.NArg() != 1 {
			fmt.Fprintln(opts.stderr, "usage: libsentra watchlist delete <watchlist-id>")
			return errUsage
		}
		resp, err = opts.client.WatchlistDelete(ctx, fs.Arg(0))
	case "alerts":
		resp, err = opts.client.WatchlistAlerts(ctx)
	default:
		fmt.Fprintln(opts.stderr, "usage: libsentra watchlist <list|add|delete|alerts>")
		return errUsage
	}
	if err != nil {
		return err
	}
	return emitToOutput(opts, func(w io.Writer) error {
		return output.WriteRawJSON(w, resp.Body)
	})
}

func emitToOutput(opts *runtimeOpts, render func(io.Writer) error) error {
	if opts.outPath == "" {
		return render(opts.stdout)
	}
	safeOut, err := resolveSafeOutputPath(opts.outPath, opts.allowExternalPaths)
	if err != nil {
		return err
	}
	var buf strings.Builder
	if err := render(&buf); err != nil {
		return err
	}
	data := []byte(buf.String())
	if err := writeFileAtomic(safeOut, data, 0o600); err != nil {
		return fmt.Errorf("write output file %s: %w", opts.outPath, err)
	}
	_, err = opts.stdout.Write(data)
	return err
}

func requireKey(opts *runtimeOpts) error {
	if strings.TrimSpace(opts.apiKey) == "" {
		return fmt.Errorf("%w: API key required (run `libsentra auth login --key ...`, set LIBSENTRA_API_KEY, or pass --key)", errUsage)
	}
	return nil
}

func loadProjectConfig(path string, allowExternal bool) (projectConfig, error) {
	clean := strings.TrimSpace(path)
	if clean == "" {
		return projectConfig{}, nil
	}
	if _, err := os.Lstat(clean); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return projectConfig{}, nil
		}
		return projectConfig{}, err
	}
	safePath, err := resolveSafeInputPath(clean, allowExternal)
	if err != nil {
		return projectConfig{}, err
	}
	if !strings.EqualFold(filepath.Ext(safePath), ".json") {
		return projectConfig{}, errors.New("project config file must use .json extension")
	}
	raw, err := readBoundedFile(safePath, 64<<10)
	if err != nil {
		return projectConfig{}, err
	}
	var cfg projectConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return projectConfig{}, errors.New("invalid JSON format in project config")
	}
	return cfg, nil
}

func normalizeEcosystem(raw string) (string, bool) {
	eco := strings.ToLower(strings.TrimSpace(raw))
	switch eco {
	case "rubygems":
		eco = "gem"
	case "go":
		eco = "golang"
	case "dotnet":
		eco = "nuget"
	case "crates.io", "rust":
		eco = "cargo"
	case "packagist", "php":
		eco = "composer"
	case "dart", "flutter", "pub.dev":
		eco = "pub"
	}
	switch eco {
	case "npm", "pypi", "maven", "gem", "golang", "nuget", "cargo", "composer", "pub":
		return eco, true
	default:
		return "", false
	}
}

func checkAllowedAPIOrigin(rawURL, apiKey, rawAllowlist string, stderr io.Writer) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return nil
	}
	if allowRaw := strings.TrimSpace(rawAllowlist); allowRaw != "" {
		allowed := false
		for _, item := range strings.Split(allowRaw, ",") {
			if strings.EqualFold(strings.TrimSpace(item), host) {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("API host %q is not permitted by LIBSENTRA_ALLOWED_API_HOSTS", host)
		}
	}
	if strings.TrimSpace(apiKey) != "" && host != "libsentra.com" && host != "localhost" {
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			fmt.Fprintf(stderr, "warning: sending API key to non-default API host %q\n", host)
		}
	}
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func fallbackStr(v, def string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return def
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `libsentra — Explainable package threat analysis across open-source ecosystems

Usage:
  libsentra [global flags] <command> [arguments]

Commands:
  scan [purl|file|dir]              Scan a PURL, manifest, SBOM, or CI/CD pipeline (default: .)
  scan-image [--docker IMG | TAR]   Scan container image tar/OCI layout for malware and config risks
  ci-comment [--path DIR]           Scan manifests and post idempotent GitHub PR or GitLab MR comment
  sbom <snapshots|alerts>           List tracked SBOM snapshots or check retroactive escalation alerts
  manifest <file>                   Scan a dependency manifest or lockfile
  lookup <purl>                     Look up cached verdict & report for a package PURL
  diff <from-purl> <to-purl>        Compare findings between two package versions
  upload <ecosystem> <archive>      Analyze a private package archive
  watchlist <list|add|delete|alerts> Manage package release watchlists
  guard [--] <cmd> [args...]        Pre-install malware gate for npm, npx, pip, uv, uvx, go, cargo, gem, composer, dart, brew
  guard init [zsh|bash|fish]        Print workstation shell wrapper functions (--system for MDM)
  guard doctor                      Check guard API entitlement, MDM lock, and shell hooks
  audit [--offline] [--json]        Audit local AI MCP configs, Agent Skills, IDE extensions, and Guard readiness (0-100 scorecard)
  setup [--shell zsh|bash|fish]     One-command workstation setup: install Free shell guard hooks + register read-only MCP server
  mcp                               Run stdio MCP server for Claude Code, Cursor, Windsurf, and Codex
  auth <login|status|logout>        Authenticate and verify API quota/plan
  version                           Print version information

Global Flags:
  --api URL               LibSentra API base URL (default https://libsentra.com)
  --key KEY               LibSentra API key (prefer LIBSENTRA_API_KEY or saved login; visible in ps if passed via CLI)
  --fail-on LEVEL         Policy threshold: malicious (default), suspicious, or none
  --format FMT            Output format: table (default), json, sarif, cyclonedx, stix, spdx, openvex, or markdown
  --out FILE              Write rendered output to FILE in addition to stdout
  --config FILE           Project config path (default .libsentra.json)
  --ignore-repo-config    Ignore repo .libsentra.json exclusions/ignores in CI gates
  --allow-external-paths  Allow file inputs/outputs outside working directory
  --allow-private-api     Allow private/internal HTTPS API endpoints

Exit Codes:
  0  Clean / policy gate passed
  1  Network or server error
  2  Invalid usage or arguments
  3  Policy gate failed (--fail-on / --fail-on-escalation)
  4  Authentication, plan permission, or daily quota error`)
}

func runMCP(opts *runtimeOpts, args []string, factory clientFactory) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if err := applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory); err != nil {
		return err
	}
	if err := requireKey(opts); err != nil {
		return err
	}
	cwd, _ := os.Getwd()
	srv := &mcp.Server{
		Client:             opts.client,
		BaseURL:            opts.apiURL,
		Version:            opts.build.Version,
		WorkspaceRoot:      cwd,
		AllowExternalPaths: opts.allowExternalPaths,
	}
	// Long-lived MCP stdio sessions run without the 5-minute single-command CLI deadline.
	return srv.Serve(context.Background(), opts.stdin, opts.stdout)
}

func batchAPIFormat(fmtVal output.Format) string {
	switch fmtVal {
	case output.FormatSARIF:
		return "sarif"
	case output.FormatCycloneDX:
		return "cyclonedx"
	case output.FormatSTIX:
		return "stix"
	case output.FormatSPDX:
		return "spdx"
	case output.FormatOpenVEX:
		return "openvex"
	default:
		return "json"
	}
}

func runScanImage(ctx context.Context, opts *runtimeOpts, args []string, factory clientFactory) error {
	fs := flag.NewFlagSet("scan-image", flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)
	dockerFlag := fs.String("docker", "", "Inspect a local Docker image via docker save <image:tag>")
	trackFlag := fs.String("track", "", "Track container SBOM snapshot for retroactive alerts (true|false)")
	projFlag := fs.String("project", "", "Project label attached to tracked SBOM snapshot")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if err := applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory); err != nil {
		return err
	}
	if err := requireKey(opts); err != nil {
		return err
	}

	dockerRef := strings.TrimSpace(*dockerFlag)
	var (
		imgRes   container.ImageScanResult
		err      error
		imgLabel string
	)
	if dockerRef != "" {
		if err := container.ValidateImageRef(dockerRef); err != nil {
			return fmt.Errorf("%w: %v", errUsage, err)
		}
		imgLabel = dockerRef
		cmd := exec.CommandContext(ctx, "docker", "save", dockerRef)
		stdoutPipe, pErr := cmd.StdoutPipe()
		if pErr != nil {
			return fmt.Errorf("docker save pipe: %w", pErr)
		}
		var errBuf bytes.Buffer
		cmd.Stderr = &errBuf
		if sErr := cmd.Start(); sErr != nil {
			return fmt.Errorf("start docker save: %w", sErr)
		}
		imgRes, err = container.ExtractImageTar(stdoutPipe)
		waitErr := cmd.Wait()
		if err == nil && waitErr != nil {
			err = fmt.Errorf("docker save failed: %s (%w)", strings.TrimSpace(errBuf.String()), waitErr)
		}
	} else {
		if fs.NArg() != 1 {
			fmt.Fprintln(opts.stderr, "usage: libsentra scan-image [flags] <image.tar|->  OR  libsentra scan-image --docker <image:tag>")
			return errUsage
		}
		target := strings.TrimSpace(fs.Arg(0))
		if target == "-" {
			imgLabel = "stdin-image.tar"
			imgRes, err = container.ExtractImageTar(opts.stdin)
		} else {
			safePath, pathErr := resolveSafeInputPath(target, opts.allowExternalPaths)
			if pathErr != nil {
				return fmt.Errorf("validate %s: %w", target, pathErr)
			}
			f, openErr := os.Open(safePath)
			if openErr != nil {
				return fmt.Errorf("open %s: %w", target, openErr)
			}
			defer f.Close()
			imgLabel = filepath.Base(target)
			imgRes, err = container.ExtractImageTar(f)
		}
	}
	if err != nil {
		return err
	}
	if imgRes.ImageName != "" {
		imgLabel = imgRes.ImageName
	}
	if len(imgRes.PURLs) == 0 && len(imgRes.AIComponents) == 0 && len(imgRes.Findings) == 0 {
		return fmt.Errorf("no packages, AI models, or config metadata found in container image %q", imgLabel)
	}

	bomBytes, err := container.BuildCycloneDX(imgLabel, imgRes)
	if err != nil {
		return fmt.Errorf("build container CycloneDX BOM: %w", err)
	}

	apiFormat := batchAPIFormat(opts.format)
	var (
		parsed  api.BatchScanResult
		rawResp []byte
		lastRL  api.RateLimit
	)
	if len(imgRes.PURLs) > 0 || len(imgRes.AIComponents) > 0 {
		resp, scanErr := opts.client.ScanManifestWithOptions(ctx, "container-"+filepath.Base(imgLabel)+".cdx.json", apiFormat, strings.TrimSpace(*trackFlag), strings.TrimSpace(*projFlag), bomBytes)
		if scanErr != nil {
			return scanErr
		}
		rawResp = resp.Body
		lastRL = resp.RateLimit
	} else {
		parsed = api.BatchScanResult{
			SchemaVersion: "1.0",
			GeneratedAt:   time.Now().UTC(),
			Filename:      imgLabel,
			ManifestType:  "container-image",
			Authenticated: true,
			Summary:       api.BatchSummary{OverallPolicy: "ALLOW"},
		}
	}

	var violated bool
	switch opts.format {
	case output.FormatSARIF:
		if len(rawResp) > 0 {
			if policy.CheckSARIF(rawResp, opts.failOn, opts.ignore) {
				violated = true
			}
			merged, err := output.MergeSARIF([][]byte{rawResp})
			if err != nil {
				return err
			}
			if err := emitToOutput(opts, func(w io.Writer) error { _, wErr := w.Write(merged); return wErr }); err != nil {
				return err
			}
		}
	case output.FormatCycloneDX:
		if len(rawResp) > 0 {
			if policy.CheckCycloneDX(rawResp, opts.failOn, opts.ignore) {
				violated = true
			}
			merged, err := output.MergeCycloneDX([][]byte{rawResp})
			if err != nil {
				return err
			}
			if err := emitToOutput(opts, func(w io.Writer) error { _, wErr := w.Write(merged); return wErr }); err != nil {
				return err
			}
		}
	case output.FormatSTIX:
		if len(rawResp) > 0 {
			if policy.CheckSTIX(rawResp, opts.failOn, opts.ignore) {
				violated = true
			}
			merged, err := output.MergeSTIX([][]byte{rawResp})
			if err != nil {
				return err
			}
			if err := emitToOutput(opts, func(w io.Writer) error { _, wErr := w.Write(merged); return wErr }); err != nil {
				return err
			}
		}
	case output.FormatSPDX:
		if len(rawResp) > 0 {
			if policy.CheckSPDX3(rawResp, opts.failOn, opts.ignore) {
				violated = true
			}
			merged, err := output.MergeSPDX3([][]byte{rawResp})
			if err != nil {
				return err
			}
			if err := emitToOutput(opts, func(w io.Writer) error { _, wErr := w.Write(merged); return wErr }); err != nil {
				return err
			}
		}
	case output.FormatOpenVEX:
		if len(rawResp) > 0 {
			if policy.CheckOpenVEX(rawResp, opts.failOn, opts.ignore) {
				violated = true
			}
			merged, err := output.MergeOpenVEX([][]byte{rawResp})
			if err != nil {
				return err
			}
			if err := emitToOutput(opts, func(w io.Writer) error { _, wErr := w.Write(merged); return wErr }); err != nil {
				return err
			}
		}
	default:
		if len(rawResp) > 0 {
			if err := json.Unmarshal(rawResp, &parsed); err != nil {
				return fmt.Errorf("decode container scan response: %w", err)
			}
		}
		for _, f := range imgRes.Findings {
			parsed.WorkflowFindings = append(parsed.WorkflowFindings, api.WorkflowFinding{
				RuleID:      f.RuleID,
				Severity:    f.Severity,
				Title:       f.Title,
				Description: f.Description,
				File:        imgLabel,
				Remediation: f.Remediation,
			})
			parsed.Summary.WorkflowFindings++
		}
		if len(imgRes.Findings) > 0 && parsed.Summary.OverallPolicy == "ALLOW" {
			parsed.Summary.OverallPolicy = "REVIEW"
		}
		if policy.CheckBatch(parsed, opts.failOn, opts.ignore) {
			violated = true
		}
		outRaw, _ := json.Marshal(parsed)
		if err := emitToOutput(opts, func(w io.Writer) error {
			return output.RenderBatchReports(w, []output.BatchReportItem{{Path: imgLabel, Result: parsed, Raw: outRaw}}, opts.format, lastRL)
		}); err != nil {
			return err
		}
	}

	if checkImageFindingsViolated(imgRes.Findings, opts.failOn) {
		violated = true
	}
	if violated {
		return errPolicyFailed
	}
	return nil
}

func checkImageFindingsViolated(findings []container.ImageFinding, threshold policy.Threshold) bool {
	if threshold == policy.ThresholdNone {
		return false
	}
	for _, f := range findings {
		if f.RuleID == "IMG-002" {
			return threshold == policy.ThresholdMalicious || threshold == policy.ThresholdSuspicious
		}
		if threshold == policy.ThresholdSuspicious && (f.Severity == "high" || f.Severity == "critical" || f.Severity == "medium") {
			return true
		}
	}
	return false
}

func runSBOM(ctx context.Context, opts *runtimeOpts, args []string, factory clientFactory) error {
	if len(args) == 0 {
		fmt.Fprintln(opts.stderr, "usage: libsentra sbom <snapshots|alerts>")
		return errUsage
	}
	action := strings.ToLower(strings.TrimSpace(args[0]))
	fs := flag.NewFlagSet("sbom "+action, flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)
	if err := fs.Parse(args[1:]); err != nil {
		return errUsage
	}
	if err := applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory); err != nil {
		return err
	}
	if err := requireKey(opts); err != nil {
		return err
	}

	var (
		resp api.Response
		err  error
	)
	switch action {
	case "snapshots":
		resp, err = opts.client.SBOMSnapshots(ctx)
	case "alerts":
		resp, err = opts.client.SBOMRetroactiveAlerts(ctx)
	default:
		fmt.Fprintln(opts.stderr, "usage: libsentra sbom <snapshots|alerts>")
		return errUsage
	}
	if err != nil {
		return err
	}
	if err := emitToOutput(opts, func(w io.Writer) error {
		return output.WriteRawJSON(w, resp.Body)
	}); err != nil {
		return err
	}
	if action == "alerts" && opts.failOn != policy.ThresholdNone {
		var summary struct {
			CriticalEscalations int `json:"critical_escalations"`
			HighEscalations     int `json:"high_escalations"`
		}
		if json.Unmarshal(resp.Body, &summary) == nil {
			if summary.CriticalEscalations > 0 && (opts.failOn == policy.ThresholdMalicious || opts.failOn == policy.ThresholdSuspicious) {
				return errPolicyFailed
			}
			if summary.HighEscalations > 0 && opts.failOn == policy.ThresholdSuspicious {
				return errPolicyFailed
			}
		}
	}
	return nil
}
