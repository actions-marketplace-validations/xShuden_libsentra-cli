package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/xShuden/libsentra-cli/internal/guard"
)

type cmdExitError struct {
	code int
	err  error
}

func (e cmdExitError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return fmt.Sprintf("command exited with status %d", e.code)
}

func (e cmdExitError) Unwrap() error {
	return e.err
}

func runGuard(ctx context.Context, opts *runtimeOpts, args []string, factory clientFactory) error {
	if len(args) > 0 && strings.EqualFold(strings.TrimSpace(args[0]), "init") {
		shell := "zsh"
		systemWide := false
		for _, a := range args[1:] {
			if a == "--system" {
				systemWide = true
				continue
			}
			if !strings.HasPrefix(a, "-") {
				shell = a
			}
		}
		script, err := guard.GenerateShellInitWithOptions(shell, systemWide)
		if err != nil {
			return fmt.Errorf("%w: %v", errUsage, err)
		}
		_, err = io.WriteString(opts.stdout, script)
		return err
	}
	if len(args) > 0 && strings.EqualFold(strings.TrimSpace(args[0]), "doctor") {
		fs := flag.NewFlagSet("guard doctor", flag.ContinueOnError)
		fs.SetOutput(opts.stderr)
		webhookFlag := fs.String("webhook-url", "", "Optional SIEM webhook endpoint for blocked/warned installs")
		apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)
		if err := fs.Parse(args[1:]); err != nil {
			return errUsage
		}
		_ = applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory)
		return guard.RunDoctor(ctx, opts.client, guard.Options{WebhookURL: *webhookFlag}, opts.stdout)
	}

	fs := flag.NewFlagSet("guard", flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	flagStrict := fs.Bool("strict", false, "Block suspicious, unanalyzed, and unofficial Homebrew tap packages without prompting")
	flagDryRun := fs.Bool("dry-run", false, "Inspect targets and evaluate policy without executing the package manager")
	flagYes := fs.Bool("yes", false, "Non-interactive mode: proceed without prompting on warnable findings")
	flagAllowTaps := fs.Bool("allow-unverified-taps", false, "Allow third-party Homebrew taps unless malicious indicators are present")
	flagWebhook := fs.String("webhook-url", "", "SIEM webhook URL for workstation block/warning telemetry (overrides LIBSENTRA_GUARD_WEBHOOK_URL)")
	apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)

	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(opts.stderr, "usage: libsentra guard [--strict] [--dry-run] [--yes] [--webhook-url URL] [--] <npm|npx|pip|uv|uvx|go|cargo|gem|composer|dart|brew> [args...]")
		fmt.Fprintln(opts.stderr, "       libsentra guard init [zsh|bash|fish] [--system]")
		fmt.Fprintln(opts.stderr, "       libsentra guard doctor")
		return errUsage
	}
	if err := applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory); err != nil {
		return err
	}

	code, err := guard.Run(ctx, cmdArgs, opts.client, guard.Options{
		Strict:              *flagStrict,
		DryRun:              *flagDryRun,
		NonInteractive:      *flagYes,
		FailOn:              opts.failOn,
		AllowUnverifiedTaps: *flagAllowTaps,
		WebhookURL:          *flagWebhook,
		ReportBaseURL:       opts.apiURL,
	}, opts.stdin, opts.stdout, opts.stderr)
	if err != nil {
		return err
	}
	if code == guard.ExitPolicyFailed {
		return errPolicyFailed
	}
	if code != guard.ExitOK {
		return cmdExitError{code: code}
	}
	return nil
}
