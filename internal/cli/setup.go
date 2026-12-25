package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	guardBlockStart = "# >>> libsentra guard >>>"
	guardBlockEnd   = "# <<< libsentra guard <<<"
)

func runSetup(_ context.Context, opts *runtimeOpts, args []string) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	flagShell := fs.String("shell", "", "Target shell profile: zsh, bash, or fish (auto-detected from $SHELL)")
	flagDryRun := fs.Bool("dry-run", false, "Preview changes without modifying shell profiles or MCP configs")
	flagNoGuard := fs.Bool("no-guard", false, "Skip installing Workstation Install Guard shell hooks")
	flagNoMCP := fs.Bool("no-mcp", false, "Skip registering read-only LibSentra MCP server in detected AI coding agents")
	flagMinAge := fs.String("min-release-age", "", "Optional default cooldown age exported in shell profile (e.g. 24h)")
	flagNoScripts := fs.Bool("no-scripts", false, "Export LIBSENTRA_GUARD_NO_SCRIPTS=1 in shell profile")
	flagHome := fs.String("home", "", "Override home directory")

	if err := fs.Parse(args); err != nil {
		return errUsage
	}

	home := strings.TrimSpace(*flagHome)
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("resolve home directory: %w", err)
		}
		home = h
	}

	minAgeHours := 0
	if rawAge := strings.TrimSpace(*flagMinAge); rawAge != "" {
		if hrs, err := strconv.Atoi(rawAge); err == nil && hrs > 0 {
			minAgeHours = hrs
		} else if d, err := time.ParseDuration(rawAge); err == nil && d >= time.Hour {
			minAgeHours = int(d / time.Hour)
		} else {
			return fmt.Errorf("%w: invalid --min-release-age %q (expected e.g. 24h or positive hours)", errUsage, rawAge)
		}
	}

	var actions []string
	var reloadHint string

	// 1. Shell Guard hook installation.
	if !*flagNoGuard {
		shellName := detectTargetShell(*flagShell)
		rcPath, err := shellProfilePath(home, shellName)
		if err != nil {
			return fmt.Errorf("%w: %v", errUsage, err)
		}
		block := buildGuardShellBlock(shellName, minAgeHours, *flagNoScripts)
		changed, err := upsertManagedBlock(rcPath, guardBlockStart, guardBlockEnd, block, *flagDryRun)
		if err != nil {
			return fmt.Errorf("update %s: %w", rcPath, err)
		}
		if *flagDryRun {
			actions = append(actions, fmt.Sprintf("[dry-run] Would configure %s guard hook in %s", shellName, rcPath))
		} else if changed {
			actions = append(actions, fmt.Sprintf("[ok] Configured %s guard hook in %s", shellName, rcPath))
		} else {
			actions = append(actions, fmt.Sprintf("[ok] %s guard hook already up to date in %s", shellName, rcPath))
		}
		if shellName == "fish" {
			reloadHint = fmt.Sprintf("source %s", rcPath)
		} else {
			reloadHint = fmt.Sprintf("source %s", rcPath)
		}
	}

	// 2. AI Coding Agent MCP server auto-registration (only for installed agents).
	if !*flagNoMCP {
		mcpTargets := []struct {
			Label      string
			DetectDir  string
			ConfigPath string
		}{
			{"Cursor", filepath.Join(home, ".cursor"), filepath.Join(home, ".cursor", "mcp.json")},
			{"Windsurf", filepath.Join(home, ".windsurf"), filepath.Join(home, ".windsurf", "mcp_config.json")},
			{"Claude Desktop (macOS)", filepath.Join(home, "Library", "Application Support", "Claude"), filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")},
			{"Claude Desktop (Linux)", filepath.Join(home, ".config", "Claude"), filepath.Join(home, ".config", "Claude", "claude_desktop_config.json")},
			{"Antigravity", filepath.Join(home, ".gemini", "antigravity"), filepath.Join(home, ".gemini", "antigravity", "mcp_config.json")},
		}
		mcpFound := 0
		for _, t := range mcpTargets {
			fi, err := os.Stat(t.DetectDir)
			if err != nil || !fi.IsDir() {
				continue
			}
			mcpFound++
			changed, err := registerLibSentraMCP(t.ConfigPath, *flagDryRun)
			if err != nil {
				actions = append(actions, fmt.Sprintf("[warn] Could not update %s MCP config (%s): %v", t.Label, t.ConfigPath, err))
				continue
			}
			if *flagDryRun {
				actions = append(actions, fmt.Sprintf("[dry-run] Would register read-only `libsentra` MCP server in %s (%s)", t.Label, t.ConfigPath))
			} else if changed {
				actions = append(actions, fmt.Sprintf("[ok] Registered read-only `libsentra` MCP server in %s (%s)", t.Label, t.ConfigPath))
			} else {
				actions = append(actions, fmt.Sprintf("[ok] `libsentra` MCP server already registered in %s (%s)", t.Label, t.ConfigPath))
			}
		}
		if mcpFound == 0 {
			actions = append(actions, "[info] No Cursor, Windsurf, Claude Desktop, or Antigravity config directories detected (skipped MCP auto-registration).")
		}
	}

	fmt.Fprintln(opts.stdout, "LibSentra Workstation Setup")
	fmt.Fprintln(opts.stdout, "===========================")
	for _, a := range actions {
		fmt.Fprintln(opts.stdout, a)
	}
	fmt.Fprintln(opts.stdout)
	if reloadHint != "" && !*flagDryRun {
		fmt.Fprintf(opts.stdout, "Reload your shell:  %s\n", reloadHint)
	}
	if strings.TrimSpace(opts.apiKey) == "" {
		fmt.Fprintln(opts.stdout, "Create a Free API key (50 lookups/day + Workstation Guard): https://libsentra.com/signup")
		fmt.Fprintln(opts.stdout, "Then authenticate once:  libsentra auth login")
	} else {
		fmt.Fprintln(opts.stdout, "Verify readiness:   libsentra guard doctor && libsentra audit")
	}
	return nil
}

func detectTargetShell(flagVal string) string {
	if s := strings.ToLower(strings.TrimSpace(flagVal)); s != "" {
		return s
	}
	base := strings.ToLower(filepath.Base(strings.TrimSpace(os.Getenv("SHELL"))))
	switch base {
	case "zsh", "bash", "fish":
		return base
	}
	if runtime.GOOS == "darwin" {
		return "zsh"
	}
	return "bash"
}

func shellProfilePath(home, shellName string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(shellName)) {
	case "zsh":
		return filepath.Join(home, ".zshrc"), nil
	case "bash":
		return filepath.Join(home, ".bashrc"), nil
	case "fish":
		return filepath.Join(home, ".config", "fish", "config.fish"), nil
	default:
		return "", fmt.Errorf("unsupported shell %q (supported: zsh, bash, fish)", shellName)
	}
}

func buildGuardShellBlock(shellName string, minAgeHours int, noScripts bool) string {
	var b strings.Builder
	b.WriteString(guardBlockStart + "\n")
	b.WriteString("# LibSentra Workstation Install Guard (Free & Paid) — https://libsentra.com/docs#workstation-guard\n")
	if shellName == "fish" {
		b.WriteString("if type -q libsentra\n")
		if minAgeHours > 0 {
			fmt.Fprintf(&b, "    set -gx LIBSENTRA_GUARD_MIN_RELEASE_AGE_HOURS %d\n", minAgeHours)
		}
		if noScripts {
			b.WriteString("    set -gx LIBSENTRA_GUARD_NO_SCRIPTS 1\n")
		}
		b.WriteString("    libsentra guard init fish | source\n")
		b.WriteString("end\n")
	} else {
		b.WriteString("if command -v libsentra >/dev/null 2>&1; then\n")
		if minAgeHours > 0 {
			fmt.Fprintf(&b, "  export LIBSENTRA_GUARD_MIN_RELEASE_AGE_HOURS=%d\n", minAgeHours)
		}
		if noScripts {
			b.WriteString("  export LIBSENTRA_GUARD_NO_SCRIPTS=1\n")
		}
		fmt.Fprintf(&b, "  eval \"$(libsentra guard init %s)\"\n", shellName)
		b.WriteString("fi\n")
	}
	b.WriteString(guardBlockEnd + "\n")
	return b.String()
}

func upsertManagedBlock(path, startMarker, endMarker, block string, dryRun bool) (bool, error) {
	existingBytes, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	existing := string(existingBytes)

	var updated string
	startIdx := strings.Index(existing, startMarker)
	endIdx := strings.Index(existing, endMarker)
	if startIdx >= 0 && endIdx > startIdx {
		afterEnd := endIdx + len(endMarker)
		if afterEnd < len(existing) && existing[afterEnd] == '\n' {
			afterEnd++
		}
		updated = existing[:startIdx] + block + existing[afterEnd:]
	} else {
		if existing != "" && !strings.HasSuffix(existing, "\n") {
			existing += "\n"
		}
		if existing != "" {
			existing += "\n"
		}
		updated = existing + block
	}

	if updated == string(existingBytes) {
		return false, nil
	}
	if dryRun {
		return true, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, err
	}
	perm := os.FileMode(0o600)
	if fi, statErr := os.Stat(path); statErr == nil {
		perm = fi.Mode().Perm()
	}
	if err := os.WriteFile(path, []byte(updated), perm); err != nil {
		return false, err
	}
	return true, nil
}

func registerLibSentraMCP(configPath string, dryRun bool) (bool, error) {
	root := make(map[string]any)
	raw, err := os.ReadFile(configPath)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &root); err != nil {
			return false, fmt.Errorf("invalid existing JSON: %w", err)
		}
	}

	servers, ok := root["mcpServers"].(map[string]any)
	if !ok || servers == nil {
		servers = make(map[string]any)
	}
	desired := map[string]any{
		"command": "libsentra",
		"args":    []any{"mcp"},
	}

	prevJSON, _ := json.Marshal(servers["libsentra"])
	wantJSON, _ := json.Marshal(desired)
	if bytes.Equal(prevJSON, wantJSON) {
		return false, nil
	}

	servers["libsentra"] = desired
	root["mcpServers"] = servers

	if dryRun {
		return true, nil
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return false, err
	}
	out = append(out, '\n')
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		return false, err
	}
	return true, os.WriteFile(configPath, out, 0o600)
}
