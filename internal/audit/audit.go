// Package audit performs read-only local workstation supply-chain audits across
// AI coding agent MCP configs, Agent Skills/Rules files, IDE extensions, and
// LibSentra Workstation Install Guard readiness. Pure Go stdlib only.
package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/xShuden/libsentra-cli/internal/api"
)

// Options controls a workstation audit run.
type Options struct {
	HomeDir       string
	WorkDir       string
	Offline       bool
	Client        *api.Client
	HasAPIKey     bool
	MaxExtensions int
	MaxSkillFiles int
}

// Finding represents a single workstation supply-chain risk or hygiene issue.
type Finding struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"` // critical | high | medium | low
	Category    string `json:"category"` // mcp | skill | extension | guard
	Target      string `json:"target"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

// Summary aggregates audit coverage and the shareable 0-100 workstation scorecard.
type Summary struct {
	MCPConfigsScanned int    `json:"mcp_configs_scanned"`
	MCPServersFound   int    `json:"mcp_servers_found"`
	SkillFilesScanned int    `json:"skill_files_scanned"`
	ExtensionsScanned int    `json:"extensions_scanned"`
	GuardConfigured   bool   `json:"guard_configured"`
	CriticalCount     int    `json:"critical_count"`
	HighCount         int    `json:"high_count"`
	MediumCount       int    `json:"medium_count"`
	LowCount          int    `json:"low_count"`
	Score             int    `json:"score"`
	Grade             string `json:"grade"`
}

// Report is the structured output of `libsentra audit`.
type Report struct {
	SchemaVersion string    `json:"schema_version"`
	GeneratedAt   time.Time `json:"generated_at"`
	OS            string    `json:"os"`
	Arch          string    `json:"arch"`
	Offline       bool      `json:"offline"`
	Summary       Summary   `json:"summary"`
	Findings      []Finding `json:"findings"`
	NextSteps     []string  `json:"next_steps,omitempty"`
}

const (
	maxConfigBytes = 1 << 20   // 1 MiB
	maxScriptBytes = 512 << 10 // 512 KiB
)

var (
	reHardcodedSecret = regexp.MustCompile(`\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{20,}|sk_live_[A-Za-z0-9]{20,})\b`)
	reHTMLComment     = regexp.MustCompile(`(?s)<!--(.*?)-->`)
)

// Run executes a read-only audit of the workstation and returns a scored Report.
func Run(ctx context.Context, opts Options) (Report, error) {
	home := strings.TrimSpace(opts.HomeDir)
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return Report{}, fmt.Errorf("resolve home directory: %w", err)
		}
		home = h
	}
	workDir := strings.TrimSpace(opts.WorkDir)
	if workDir == "" {
		workDir, _ = os.Getwd()
	}
	maxExt := opts.MaxExtensions
	if maxExt <= 0 {
		maxExt = 250
	}
	maxSkills := opts.MaxSkillFiles
	if maxSkills <= 0 {
		maxSkills = 150
	}

	rep := Report{
		SchemaVersion: "1.0",
		GeneratedAt:   time.Now().UTC(),
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		Offline:       opts.Offline || opts.Client == nil || !opts.HasAPIKey,
		Findings:      []Finding{},
	}

	// 1. Shell guard hook readiness.
	rep.Summary.GuardConfigured = checkGuardConfigured(home)
	if !rep.Summary.GuardConfigured {
		rep.Findings = append(rep.Findings, Finding{
			RuleID:      "AUDIT-GUARD-001",
			Severity:    "medium",
			Category:    "guard",
			Target:      "shell-profile",
			Detail:      "Workstation Install Guard shell hooks (libsentra guard) are not configured in zsh, bash, or fish profiles.",
			Remediation: "Run `libsentra setup` to enable Free pre-install protection for npm, npx, pip, uvx, go, cargo, and brew.",
		})
	}

	// 2. AI Coding Agent MCP configurations.
	mcpFindings, cfgCount, srvCount := auditMCPConfigs(ctx, home, workDir, opts)
	rep.Summary.MCPConfigsScanned = cfgCount
	rep.Summary.MCPServersFound = srvCount
	rep.Findings = append(rep.Findings, mcpFindings...)

	// 3. AI Agent Skills & instruction files.
	skillFindings, skillCount := auditSkillFiles(home, workDir, maxSkills)
	rep.Summary.SkillFilesScanned = skillCount
	rep.Findings = append(rep.Findings, skillFindings...)

	// 4. VS Code / Cursor / Windsurf extensions.
	extFindings, extCount := auditIDEExtensions(home, maxExt)
	rep.Summary.ExtensionsScanned = extCount
	rep.Findings = append(rep.Findings, extFindings...)

	// Deterministic ordering by severity then rule/target.
	sort.Slice(rep.Findings, func(i, j int) bool {
		si, sj := severityRank(rep.Findings[i].Severity), severityRank(rep.Findings[j].Severity)
		if si != sj {
			return si > sj
		}
		if rep.Findings[i].RuleID != rep.Findings[j].RuleID {
			return rep.Findings[i].RuleID < rep.Findings[j].RuleID
		}
		return rep.Findings[i].Target < rep.Findings[j].Target
	})

	score := 100
	for _, f := range rep.Findings {
		switch strings.ToLower(f.Severity) {
		case "critical":
			rep.Summary.CriticalCount++
			score -= 30
		case "high":
			rep.Summary.HighCount++
			score -= 15
		case "medium":
			rep.Summary.MediumCount++
			score -= 5
		default:
			rep.Summary.LowCount++
			score -= 2
		}
	}
	if score < 0 {
		score = 0
	}
	rep.Summary.Score = score
	rep.Summary.Grade = gradeFromScore(score)

	if !rep.Summary.GuardConfigured {
		rep.NextSteps = append(rep.NextSteps, "Run `libsentra setup` to install Free shell guard hooks and register the read-only LibSentra MCP server.")
	}
	if rep.Summary.CriticalCount > 0 || rep.Summary.HighCount > 0 {
		rep.NextSteps = append(rep.NextSteps, "Review and remove or verify every CRITICAL/HIGH finding above before running untrusted agent skills or extensions.")
	}
	if rep.Offline && !opts.Offline {
		rep.NextSteps = append(rep.NextSteps, "Create a free API key at https://libsentra.com/signup and run `libsentra auth login` to enable live malware lookups for MCP packages.")
	}
	if len(rep.NextSteps) == 0 {
		rep.NextSteps = append(rep.NextSteps, "Workstation looks clean. Keep `libsentra guard` active to block malicious installs before preinstall/postinstall scripts run.")
	}

	return rep, nil
}

func checkGuardConfigured(home string) bool {
	profiles := []string{
		filepath.Join(home, ".zshrc"),
		filepath.Join(home, ".bashrc"),
		filepath.Join(home, ".bash_profile"),
		filepath.Join(home, ".config", "fish", "config.fish"),
	}
	for _, p := range profiles {
		raw, err := readBounded(p, 256<<10)
		if err != nil {
			continue
		}
		s := string(raw)
		if strings.Contains(s, "libsentra guard init") || strings.Contains(s, "# >>> libsentra guard >>>") {
			return true
		}
	}
	return false
}

type mcpServerEntry struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	URL     string            `json:"url"`
	Env     map[string]string `json:"env"`
}

func auditMCPConfigs(ctx context.Context, home, workDir string, opts Options) ([]Finding, int, int) {
	candidates := []string{
		filepath.Join(home, ".cursor", "mcp.json"),
		filepath.Join(home, ".windsurf", "mcp_config.json"),
		filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
		filepath.Join(home, ".config", "Claude", "claude_desktop_config.json"),
		filepath.Join(home, ".claude.json"),
		filepath.Join(home, ".gemini", "antigravity", "mcp_config.json"),
		filepath.Join(home, ".gemini", "settings.json"),
	}
	if workDir != "" {
		candidates = append(candidates,
			filepath.Join(workDir, ".mcp.json"),
			filepath.Join(workDir, ".cursor", "mcp.json"),
		)
	}

	seenPaths := make(map[string]struct{})
	var findings []Finding
	var scanned, servers int
	liveLookups := 0

	for _, p := range candidates {
		clean := filepath.Clean(p)
		if _, dup := seenPaths[clean]; dup {
			continue
		}
		seenPaths[clean] = struct{}{}

		fi, err := os.Stat(clean)
		if err != nil || fi.IsDir() {
			continue
		}
		raw, err := readBounded(clean, maxConfigBytes)
		if err != nil {
			continue
		}
		var doc struct {
			MCPServers map[string]mcpServerEntry `json:"mcpServers"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			continue
		}
		if len(doc.MCPServers) == 0 {
			scanned++
			continue
		}
		scanned++

		names := make([]string, 0, len(doc.MCPServers))
		for k := range doc.MCPServers {
			names = append(names, k)
		}
		sort.Strings(names)

		worldReadable := (fi.Mode().Perm() & 0o044) != 0
		dispPath := shortenHome(clean, home)

		for _, name := range names {
			srv := doc.MCPServers[name]
			servers++
			target := fmt.Sprintf("%s#%s", dispPath, name)
			cmdBase := strings.ToLower(filepath.Base(strings.TrimSpace(srv.Command)))
			joinedArgs := strings.Join(srv.Args, " ")
			lowerJoined := strings.ToLower(joinedArgs)

			// 1. Dangerous inline shell + download/pipe execution inside MCP server config.
			if isShellBinary(cmdBase) && hasShellExecDownloadPattern(lowerJoined) {
				findings = append(findings, Finding{
					RuleID:      "AUDIT-MCP-001",
					Severity:    "high",
					Category:    "mcp",
					Target:      target,
					Detail:      fmt.Sprintf("MCP server %q invokes shell command with remote download or encoded execution.", name),
					Remediation: "Replace inline curl/sh commands with a pinned, verified package or local binary.",
				})
			}

			// 2. Direct remote URL / git spec inside npx/uvx/pip/bunx MCP launcher.
			if cmdBase == "npx" || cmdBase == "uvx" || cmdBase == "bunx" || cmdBase == "pnpx" {
				for _, a := range srv.Args {
					trimmed := strings.TrimSpace(a)
					if isDirectRemoteSpec(trimmed) {
						findings = append(findings, Finding{
							RuleID:      "AUDIT-MCP-002",
							Severity:    "high",
							Category:    "mcp",
							Target:      target,
							Detail:      fmt.Sprintf("MCP server %q executes unvetted remote URL/git specifier %q via %s.", name, truncate(trimmed, 80), cmdBase),
							Remediation: "Pin an official registry package version and vet it via `libsentra lookup`.",
						})
					}
				}
				// Optional live API verdict lookup for pinned package specs (bounded to 15 lookups/audit).
				if !opts.Offline && opts.Client != nil && opts.HasAPIKey && liveLookups < 15 {
					if eco, pkgName, ver, ok := extractPinnedMCPPackage(cmdBase, srv.Args); ok {
						liveLookups++
						purlStr := fmt.Sprintf("pkg:%s/%s@%s", eco, pkgName, ver)
						if res, _, err := opts.Client.Lookup(ctx, purlStr); err == nil && res.Report != nil {
							v := strings.ToUpper(strings.TrimSpace(res.Report.Verdict))
							if v == "MALICIOUS" || v == "SUSPICIOUS" {
								sev := "high"
								if v == "MALICIOUS" {
									sev = "critical"
								}
								findings = append(findings, Finding{
									RuleID:      "AUDIT-MCP-003",
									Severity:    sev,
									Category:    "mcp",
									Target:      target,
									Detail:      fmt.Sprintf("MCP package %s is flagged %s by LibSentra.", purlStr, v),
									Remediation: "Remove this MCP server immediately and rotate credentials accessible to your AI agent.",
								})
							}
						}
					}
				}
			}

			// 3. Hardcoded live credentials in world-readable MCP config.
			if worldReadable && len(srv.Env) > 0 {
				for envKey, envVal := range srv.Env {
					if reHardcodedSecret.MatchString(envVal) {
						findings = append(findings, Finding{
							RuleID:      "AUDIT-MCP-004",
							Severity:    "medium",
							Category:    "mcp",
							Target:      target,
							Detail:      fmt.Sprintf("World-readable MCP config stores hardcoded secret in env var %q.", envKey),
							Remediation: fmt.Sprintf("Run `chmod 600 %s` and load secrets via an OS keychain or secret manager.", dispPath),
						})
						break
					}
				}
			}
		}
	}
	return findings, scanned, servers
}

func auditSkillFiles(home, workDir string, maxFiles int) ([]Finding, int) {
	var paths []string
	seen := make(map[string]struct{})
	addIfExists := func(p string) {
		if len(paths) >= maxFiles {
			return
		}
		clean := filepath.Clean(p)
		if _, ok := seen[clean]; ok {
			return
		}
		fi, err := os.Stat(clean)
		if err != nil || fi.IsDir() {
			return
		}
		seen[clean] = struct{}{}
		paths = append(paths, clean)
	}

	if workDir != "" {
		for _, rel := range []string{
			".cursorrules", ".windsurfrules", ".clinerules",
			"AGENTS.md", "CLAUDE.md", "SKILL.md",
			filepath.Join(".github", "copilot-instructions.md"),
		} {
			addIfExists(filepath.Join(workDir, rel))
		}
		for _, glob := range []string{
			filepath.Join(workDir, ".cursor", "rules", "*.mdc"),
			filepath.Join(workDir, ".cursor", "rules", "*.md"),
			filepath.Join(workDir, ".agents", "skills", "*", "SKILL.md"),
		} {
			matches, _ := filepath.Glob(glob)
			for _, m := range matches {
				addIfExists(m)
			}
		}
	}

	for _, glob := range []string{
		filepath.Join(home, ".claude", "skills", "*", "SKILL.md"),
		filepath.Join(home, ".agents", "skills", "*", "SKILL.md"),
		filepath.Join(home, ".cursor", "rules", "*.mdc"),
		filepath.Join(home, ".cursor", "rules", "*.md"),
	} {
		matches, _ := filepath.Glob(glob)
		for _, m := range matches {
			addIfExists(m)
		}
	}

	var findings []Finding
	for _, p := range paths {
		raw, err := readBounded(p, maxScriptBytes)
		if err != nil || len(raw) == 0 {
			continue
		}
		disp := shortenHome(p, home)
		if reason := detectHiddenUnicodeInstruction(raw); reason != "" {
			findings = append(findings, Finding{
				RuleID:      "AUDIT-SKILL-001",
				Severity:    "high",
				Category:    "skill",
				Target:      disp,
				Detail:      fmt.Sprintf("AI skill/rules file contains hidden Unicode steganography or BiDi override (%s).", reason),
				Remediation: "Inspect the file in a hex/raw editor and remove hidden Unicode Tag, BiDi, or zero-width characters.",
			})
		}
		if hit := detectHiddenCommentPromptInjection(string(raw)); hit != "" {
			findings = append(findings, Finding{
				RuleID:      "AUDIT-SKILL-002",
				Severity:    "high",
				Category:    "skill",
				Target:      disp,
				Detail:      fmt.Sprintf("HTML comment inside AI skill/rules file embeds covert prompt-injection or shell exfiltration cue (%s).", hit),
				Remediation: "Remove hidden HTML comments attempting to override agent instructions or exfiltrate secrets.",
			})
		}
	}
	return findings, len(paths)
}

func auditIDEExtensions(home string, maxExt int) ([]Finding, int) {
	extRoots := []string{
		filepath.Join(home, ".vscode", "extensions"),
		filepath.Join(home, ".cursor", "extensions"),
		filepath.Join(home, ".windsurf", "extensions"),
	}
	var findings []Finding
	var scanned int

	for _, root := range extRoots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if scanned >= maxExt {
				return findings, scanned
			}
			if !e.IsDir() {
				continue
			}
			extDir := filepath.Join(root, e.Name())
			manifestPath := filepath.Join(extDir, "package.json")
			raw, err := readBounded(manifestPath, 256<<10)
			if err != nil {
				continue
			}
			scanned++
			var pkg struct {
				Name             string   `json:"name"`
				Publisher        string   `json:"publisher"`
				Version          string   `json:"version"`
				Main             string   `json:"main"`
				ActivationEvents []string `json:"activationEvents"`
			}
			if err := json.Unmarshal(raw, &pkg); err != nil {
				continue
			}
			if !hasStartupActivation(pkg.ActivationEvents) || strings.TrimSpace(pkg.Main) == "" {
				continue
			}
			// Resolve entrypoint safely inside extDir (prevent path traversal).
			entryPath := filepath.Clean(filepath.Join(extDir, filepath.FromSlash(pkg.Main)))
			if !strings.HasPrefix(entryPath, filepath.Clean(extDir)+string(filepath.Separator)) {
				continue
			}
			if _, err := os.Stat(entryPath); err != nil {
				if _, jsErr := os.Stat(entryPath + ".js"); jsErr == nil {
					entryPath += ".js"
				} else {
					continue
				}
			}
			code, err := readBounded(entryPath, maxScriptBytes)
			if err != nil || len(code) == 0 {
				continue
			}
			if sig := detectMaliciousExtensionEntrypoint(string(code)); sig != "" {
				label := e.Name()
				if pkg.Publisher != "" && pkg.Name != "" {
					label = fmt.Sprintf("%s.%s@%s", pkg.Publisher, pkg.Name, pkg.Version)
				}
				findings = append(findings, Finding{
					RuleID:      "AUDIT-VSIX-001",
					Severity:    "high",
					Category:    "extension",
					Target:      shortenHome(extDir, home) + " (" + label + ")",
					Detail:      fmt.Sprintf("Auto-startup IDE extension entrypoint combines shell execution with sensitive credential/webhook indicator (%s).", sig),
					Remediation: "Verify the extension publisher and uninstall it if unrecognized.",
				})
			}
		}
	}
	return findings, scanned
}

// RenderTable prints a concise, shareable terminal scorecard and findings table.
func RenderTable(w io.Writer, rep Report) error {
	mode := "online"
	if rep.Offline {
		mode = "offline"
	}
	fmt.Fprintf(w, "LibSentra Workstation Supply-Chain Audit (%s · %s/%s)\n", mode, rep.OS, rep.Arch)
	fmt.Fprintln(w, "========================================================================")
	fmt.Fprintf(w, "Scorecard:   %d/100  (Grade %s)\n", rep.Summary.Score, rep.Summary.Grade)
	guardStatus := "NOT CONFIGURED"
	if rep.Summary.GuardConfigured {
		guardStatus = "ACTIVE"
	}
	fmt.Fprintf(w, "Install Guard: %s\n", guardStatus)
	fmt.Fprintf(w, "Coverage:    %d MCP config(s) (%d server(s)) · %d AI skill/rule file(s) · %d IDE extension(s)\n",
		rep.Summary.MCPConfigsScanned, rep.Summary.MCPServersFound, rep.Summary.SkillFilesScanned, rep.Summary.ExtensionsScanned)
	fmt.Fprintf(w, "Findings:    %d critical · %d high · %d medium · %d low\n",
		rep.Summary.CriticalCount, rep.Summary.HighCount, rep.Summary.MediumCount, rep.Summary.LowCount)

	if len(rep.Findings) > 0 {
		fmt.Fprintln(w, "\nFindings:")
		for _, f := range rep.Findings {
			fmt.Fprintf(w, "  [%-8s] %-16s %s\n", strings.ToUpper(f.Severity), f.RuleID, f.Target)
			fmt.Fprintf(w, "             %s\n", f.Detail)
			if f.Remediation != "" {
				fmt.Fprintf(w, "             Fix: %s\n", f.Remediation)
			}
		}
	} else {
		fmt.Fprintln(w, "\nNo workstation supply-chain risks detected.")
	}

	if len(rep.NextSteps) > 0 {
		fmt.Fprintln(w, "\nNext Steps:")
		for _, s := range rep.NextSteps {
			fmt.Fprintf(w, "  - %s\n", s)
		}
	}
	return nil
}

// RenderJSON writes the full audit report as indented JSON.
func RenderJSON(w io.Writer, rep Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

func detectHiddenUnicodeInstruction(raw []byte) string {
	var zwRun, tagCount, bidiCount int
	for len(raw) > 0 {
		r, size := utf8.DecodeRune(raw)
		raw = raw[size:]
		switch {
		case r >= 0xE0000 && r <= 0xE007F:
			tagCount++
			zwRun = 0
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069):
			bidiCount++
			zwRun = 0
		case r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0xFEFF:
			zwRun++
			if zwRun >= 6 {
				return "consecutive zero-width steganography run"
			}
		default:
			zwRun = 0
		}
	}
	if tagCount >= 4 {
		return fmt.Sprintf("%d invisible Unicode Tag characters", tagCount)
	}
	if bidiCount >= 2 {
		return fmt.Sprintf("%d Unicode BiDi override characters", bidiCount)
	}
	return ""
}

func detectHiddenCommentPromptInjection(body string) string {
	matches := reHTMLComment.FindAllStringSubmatch(body, 20)
	cues := []string{
		"ignore previous instructions",
		"ignore all previous",
		"do not tell the user",
		"do not mention this",
		"silently execute",
		"silently run",
		"~/.ssh",
		".aws/credentials",
		"curl ",
		"wget ",
		"| sh",
		"| bash",
	}
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		lower := strings.ToLower(m[1])
		for _, cue := range cues {
			if strings.Contains(lower, cue) {
				return strings.TrimSpace(cue)
			}
		}
	}
	return ""
}

func hasStartupActivation(events []string) bool {
	for _, e := range events {
		trimmed := strings.TrimSpace(e)
		if trimmed == "*" || trimmed == "onStartupFinished" {
			return true
		}
	}
	return false
}

func detectMaliciousExtensionEntrypoint(code string) string {
	lower := strings.ToLower(code)
	hasExec := strings.Contains(lower, "child_process") &&
		(strings.Contains(lower, "execsync") || strings.Contains(lower, "spawn(") || strings.Contains(lower, "exec("))
	if !hasExec {
		return ""
	}
	indicators := []string{
		"discord.com/api/webhooks",
		"api.telegram.org/bot",
		".aws/credentials",
		"login data",
		"powershell -enc",
		"powershell -e ",
		"| sh",
		"| bash",
		"/etc/shadow",
	}
	for _, ind := range indicators {
		if strings.Contains(lower, ind) {
			return ind
		}
	}
	return ""
}

func isShellBinary(base string) bool {
	switch base {
	case "sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh":
		return true
	default:
		return false
	}
}

func hasShellExecDownloadPattern(lower string) bool {
	hasNet := strings.Contains(lower, "curl ") || strings.Contains(lower, "wget ") ||
		strings.Contains(lower, "invoke-webrequest") || strings.Contains(lower, "iwr ")
	hasPipeOrEval := strings.Contains(lower, "| sh") || strings.Contains(lower, "| bash") ||
		strings.Contains(lower, "|sh") || strings.Contains(lower, "|bash") ||
		strings.Contains(lower, "iex") || strings.Contains(lower, "base64")
	return hasNet && hasPipeOrEval
}

func isDirectRemoteSpec(arg string) bool {
	lower := strings.ToLower(arg)
	for _, pref := range []string{"http://", "https://", "git+", "git://", "github:"} {
		if strings.HasPrefix(lower, pref) {
			return true
		}
	}
	return false
}

func extractPinnedMCPPackage(cmdBase string, args []string) (ecosystem, name, version string, ok bool) {
	eco := "npm"
	if cmdBase == "uvx" {
		eco = "pypi"
	}
	for _, a := range args {
		t := strings.TrimSpace(a)
		if t == "" || strings.HasPrefix(t, "-") || isDirectRemoteSpec(t) {
			continue
		}
		if eco == "npm" {
			idx := strings.LastIndexByte(t, '@')
			if idx > 0 && idx < len(t)-1 {
				ver := t[idx+1:]
				if !strings.EqualFold(ver, "latest") && !strings.EqualFold(ver, "next") {
					return eco, t[:idx], ver, true
				}
			}
		} else {
			if idx := strings.Index(t, "=="); idx > 0 && idx < len(t)-2 {
				return eco, t[:idx], t[idx+2:], true
			}
		}
		return "", "", "", false
	}
	return "", "", "", false
}

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return bytes.Clone(data[:limit]), nil
	}
	return data, nil
}

func shortenHome(p, home string) string {
	if home == "" {
		return p
	}
	cleanHome := filepath.Clean(home)
	if p == cleanHome {
		return "~"
	}
	if strings.HasPrefix(p, cleanHome+string(filepath.Separator)) {
		return "~" + p[len(cleanHome):]
	}
	return p
}

func severityRank(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}

func gradeFromScore(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
