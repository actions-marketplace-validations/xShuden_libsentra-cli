package cli

import (
	"context"
	"flag"
	"fmt"
	"strings"

	"github.com/xShuden/libsentra-cli/internal/audit"
	"github.com/xShuden/libsentra-cli/internal/output"
	"github.com/xShuden/libsentra-cli/internal/policy"
)

func runAudit(ctx context.Context, opts *runtimeOpts, args []string, factory clientFactory) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	flagOffline := fs.Bool("offline", false, "Run strictly offline without querying LibSentra API for pinned MCP packages")
	flagJSON := fs.Bool("json", false, "Output audit scorecard and findings as JSON")
	flagHome := fs.String("home", "", "Override home directory to audit (useful for testing or CI)")
	apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)

	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if err := applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory); err != nil {
		return err
	}

	rep, err := audit.Run(ctx, audit.Options{
		HomeDir:   strings.TrimSpace(*flagHome),
		Offline:   *flagOffline,
		Client:    opts.client,
		HasAPIKey: strings.TrimSpace(opts.apiKey) != "",
	})
	if err != nil {
		return fmt.Errorf("workstation audit failed: %w", err)
	}

	useJSON := *flagJSON || opts.format == output.FormatJSON
	if useJSON {
		if err := audit.RenderJSON(opts.stdout, rep); err != nil {
			return err
		}
	} else {
		if err := audit.RenderTable(opts.stdout, rep); err != nil {
			return err
		}
	}

	if opts.failOn == policy.ThresholdMalicious && rep.Summary.CriticalCount > 0 {
		return errPolicyFailed
	}
	if opts.failOn == policy.ThresholdSuspicious && (rep.Summary.CriticalCount > 0 || rep.Summary.HighCount > 0) {
		return errPolicyFailed
	}
	return nil
}
