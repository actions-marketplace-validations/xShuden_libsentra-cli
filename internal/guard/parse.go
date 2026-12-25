// Package guard intercepts developer package-manager installations
// (npm, pnpm, yarn, bun, npx, pip, uv, uvx, go, cargo, gem, composer, dart, brew),
// resolves unpinned package versions safely without executing install scripts,
// and blocks malicious artifacts before they reach the workstation.
package guard

import (
	"path/filepath"
	"regexp"
	"strings"
)

// Target represents one package installation target extracted from a command line.
type Target struct {
	Ecosystem        string
	Namespace        string
	Name             string
	Version          string
	RawSpec          string
	LocalFormulaPath string
	Tap              string
	IsCask           bool
	IsEphemeralExec  bool
	IsMCPOrAgent     bool
	IsDirectURL      bool
}

// ParseResult describes the parsed package manager invocation.
type ParseResult struct {
	Manager       string
	IsInstall     bool
	Targets       []Target
	ManifestFiles []string
}

var reExactSemver = regexp.MustCompile(`^[A-Za-z0-9._+!-]+$`)

// ParseCommand parses a package-manager argv slice (argv[0] = binary) and extracts
// any install targets or manifest files that should be vetted prior to execution.
func ParseCommand(argv []string) ParseResult {
	if len(argv) == 0 {
		return ParseResult{}
	}
	bin := strings.ToLower(strings.TrimSpace(filepath.Base(argv[0])))
	bin = strings.TrimSuffix(bin, ".exe")
	args := argv[1:]

	switch bin {
	case "npm", "pnpm", "yarn", "bun":
		return parseNodeManager(bin, args)
	case "npx":
		return parseNpx(args)
	case "pip", "pip3":
		return parsePip(bin, args)
	case "uv":
		if len(args) > 0 && strings.EqualFold(args[0], "pip") {
			return parsePip("uv", args[1:])
		}
		if len(args) > 0 && strings.EqualFold(args[0], "add") {
			return parsePip("uv", append([]string{"install"}, args[1:]...))
		}
		if len(args) >= 2 && strings.EqualFold(args[0], "tool") && (strings.EqualFold(args[1], "run") || strings.EqualFold(args[1], "install")) {
			return parseUvx("uv", args[2:])
		}
		return ParseResult{Manager: "uv"}
	case "uvx":
		return parseUvx("uvx", args)
	case "go":
		return parseGo(args)
	case "cargo":
		return parseCargo(args)
	case "gem":
		return parseGem(args)
	case "composer":
		return parseComposer(args)
	case "dart", "flutter":
		return parseDartPub(bin, args)
	case "brew":
		return parseBrew(args)
	default:
		return ParseResult{Manager: bin}
	}
}

func parseNodeManager(bin string, args []string) ParseResult {
	res := ParseResult{Manager: bin}
	if len(args) == 0 {
		return res
	}
	sub := ""
	subIdx := -1
	for i, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		sub = strings.ToLower(a)
		subIdx = i
		break
	}
	switch sub {
	case "install", "i", "add":
		res.IsInstall = true
	case "ci":
		res.IsInstall = true
		res.ManifestFiles = append(res.ManifestFiles, "package-lock.json")
		return res
	default:
		// Bare `yarn` with flags/no subcommand behaves as install.
		if bin == "yarn" && sub == "" {
			res.IsInstall = true
			res.ManifestFiles = append(res.ManifestFiles, "yarn.lock")
		}
		return res
	}

	skipValueFlags := map[string]bool{
		"--registry": true, "--prefix": true, "--cwd": true, "-c": true,
		"--cache": true, "--loglevel": true, "--tag": true, "--filter": true,
	}
	specs := consumePositionalArgs(args[subIdx+1:], skipValueFlags)
	if len(specs) == 0 {
		if bin == "pnpm" {
			res.ManifestFiles = append(res.ManifestFiles, "pnpm-lock.yaml")
		} else if bin == "yarn" {
			res.ManifestFiles = append(res.ManifestFiles, "yarn.lock")
		} else {
			res.ManifestFiles = append(res.ManifestFiles, "package-lock.json")
		}
		return res
	}

	for _, spec := range specs {
		if t, ok := parseNPMSpec(spec); ok {
			res.Targets = append(res.Targets, t)
		}
	}
	return res
}

func parseNPMSpec(spec string) (Target, bool) {
	trimmed := strings.TrimSpace(spec)
	if isLocalPathSpec(trimmed) {
		return Target{}, false
	}
	if isRemoteURLOrGitSpec(trimmed) {
		return Target{Ecosystem: "npm", Name: trimmed, RawSpec: spec, IsDirectURL: true}, true
	}
	// Resolve npm alias specs: "alias@npm:realpkg@1.2.3" or "npm:realpkg@1.2.3" (#42).
	rest := trimmed
	if idx := strings.Index(strings.ToLower(rest), "@npm:"); idx > 0 {
		rest = strings.TrimSpace(rest[idx+len("@npm:"):])
	} else if strings.HasPrefix(strings.ToLower(rest), "npm:") {
		rest = strings.TrimSpace(rest[len("npm:"):])
	}
	if isRemoteURLOrGitSpec(rest) {
		return Target{Ecosystem: "npm", Name: rest, RawSpec: spec, IsDirectURL: true}, true
	}
	t := Target{Ecosystem: "npm", RawSpec: spec}
	if strings.HasPrefix(rest, "@") {
		slash := strings.IndexByte(rest, '/')
		if slash <= 1 || slash+1 >= len(rest) {
			return Target{}, false
		}
		t.Namespace = rest[:slash]
		rest = rest[slash+1:]
	}
	if at := strings.LastIndexByte(rest, '@'); at > 0 {
		t.Name = rest[:at]
		rawVer := strings.TrimSpace(rest[at+1:])
		if isPinnedExactVersion(rawVer) {
			t.Version = rawVer
		}
	} else {
		t.Name = rest
	}
	if t.Name == "" || strings.ContainsAny(t.Name, "?#\\") {
		return Target{}, false
	}
	return t, true
}

func parsePip(bin string, args []string) ParseResult {
	res := ParseResult{Manager: bin}
	if len(args) == 0 || !strings.EqualFold(args[0], "install") {
		return res
	}
	res.IsInstall = true

	skipValueFlags := map[string]bool{
		"-i": true, "--index-url": true, "--extra-index-url": true,
		"-f": true, "--find-links": true, "-t": true, "--target": true,
		"-c": true, "--constraint": true, "--python": true, "--platform": true,
		"--trusted-host": true, "--cache-dir": true, "--prefix": true, "--root": true,
	}

	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if a == "-r" || a == "--requirement" {
			if i+1 < len(rest) {
				res.ManifestFiles = append(res.ManifestFiles, rest[i+1])
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "--requirement=") {
			res.ManifestFiles = append(res.ManifestFiles, strings.TrimPrefix(a, "--requirement="))
			continue
		}
		if a == "-e" || a == "--editable" {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			if skipValueFlags[a] {
				i++
			}
			continue
		}
		if t, ok := parsePyPISpec(a); ok {
			res.Targets = append(res.Targets, t)
		}
	}
	return res
}

func parsePyPISpec(spec string) (Target, bool) {
	trimmed := strings.TrimSpace(spec)
	if isLocalPathSpec(trimmed) {
		return Target{}, false
	}
	if isRemoteURLOrGitSpec(trimmed) {
		return Target{Ecosystem: "pypi", Name: trimmed, RawSpec: spec, IsDirectURL: true}, true
	}
	// Strip environment markers (; python_version < ...) and extras ([socks])
	base := trimmed
	if semi := strings.IndexByte(base, ';'); semi >= 0 {
		base = base[:semi]
	}
	base = strings.TrimSpace(base)
	if base == "" {
		return Target{}, false
	}
	// PEP 508 direct URL reference: "pkg @ https://example.com/pkg.whl" (#42).
	if _, rhs, hasAt := strings.Cut(base, " @ "); hasAt && isRemoteURLOrGitSpec(strings.TrimSpace(rhs)) {
		return Target{Ecosystem: "pypi", Name: base, RawSpec: spec, IsDirectURL: true}, true
	}
	t := Target{Ecosystem: "pypi", RawSpec: spec}

	if eq := strings.Index(base, "=="); eq > 0 {
		namePart := strings.TrimSpace(base[:eq])
		verPart := strings.TrimSpace(base[eq+2:])
		if br := strings.IndexByte(namePart, '['); br > 0 {
			namePart = namePart[:br]
		}
		t.Name = namePart
		if isPinnedExactVersion(verPart) {
			t.Version = verPart
		}
		return t, t.Name != ""
	}

	// Unpinned spec with >=, <=, ~=, !=, >, <, or bare name
	for _, sep := range []string{">=", "<=", "~=", "!=", ">", "<", "["} {
		if idx := strings.Index(base, sep); idx > 0 {
			base = base[:idx]
		}
	}
	t.Name = strings.TrimSpace(base)
	if t.Name == "" || strings.ContainsAny(t.Name, "/\\?#") {
		return Target{}, false
	}
	return t, true
}

func parseGo(args []string) ParseResult {
	res := ParseResult{Manager: "go"}
	if len(args) == 0 {
		return res
	}
	sub := strings.ToLower(args[0])
	if sub != "get" && sub != "install" {
		return res
	}
	res.IsInstall = true

	skipValueFlags := map[string]bool{"-mod": true, "-modfile": true, "-tags": true, "-o": true}
	for _, spec := range consumePositionalArgs(args[1:], skipValueFlags) {
		if strings.HasPrefix(spec, ".") || !strings.Contains(spec, "/") {
			continue
		}
		mod := spec
		ver := ""
		if at := strings.LastIndexByte(spec, '@'); at > 0 {
			mod = spec[:at]
			cand := spec[at+1:]
			if cand != "" && !strings.EqualFold(cand, "latest") && !strings.EqualFold(cand, "none") && isPinnedExactVersion(cand) {
				ver = cand
			}
		}
		segs := strings.Split(mod, "/")
		if len(segs) < 2 {
			continue
		}
		res.Targets = append(res.Targets, Target{
			Ecosystem: "golang",
			Namespace: strings.Join(segs[:len(segs)-1], "/"),
			Name:      segs[len(segs)-1],
			Version:   ver,
			RawSpec:   spec,
		})
	}
	return res
}

func parseCargo(args []string) ParseResult {
	res := ParseResult{Manager: "cargo"}
	if len(args) == 0 {
		return res
	}
	sub := strings.ToLower(args[0])
	if sub != "add" && sub != "install" {
		return res
	}
	res.IsInstall = true

	var pinnedFlagVer string
	rest := args[1:]
	var specs []string
	skipValueFlags := map[string]bool{
		"--features": true, "-F": true, "--registry": true,
		"--git": true, "--branch": true, "--tag": true, "--rev": true,
		"--path": true, "--manifest-path": true, "--root": true,
	}
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if a == "--version" || a == "-v" {
			if i+1 < len(rest) {
				pinnedFlagVer = rest[i+1]
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "--version=") {
			pinnedFlagVer = strings.TrimPrefix(a, "--version=")
			continue
		}
		if strings.HasPrefix(a, "-") {
			if skipValueFlags[a] {
				i++
			}
			continue
		}
		specs = append(specs, a)
	}
	for _, s := range specs {
		if isLocalOrURLSpec(s) {
			continue
		}
		name, ver := s, ""
		if at := strings.LastIndexByte(s, '@'); at > 0 {
			name = s[:at]
			if isPinnedExactVersion(s[at+1:]) {
				ver = s[at+1:]
			}
		} else if len(specs) == 1 && isPinnedExactVersion(pinnedFlagVer) {
			ver = pinnedFlagVer
		}
		if name != "" {
			res.Targets = append(res.Targets, Target{Ecosystem: "cargo", Name: name, Version: ver, RawSpec: s})
		}
	}
	return res
}

func parseGem(args []string) ParseResult {
	res := ParseResult{Manager: "gem"}
	if len(args) == 0 || !strings.EqualFold(args[0], "install") {
		return res
	}
	res.IsInstall = true

	var flagVer string
	var specs []string
	skipValueFlags := map[string]bool{"--source": true, "-s": true, "-i": true, "-n": true, "--platform": true}
	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if a == "-v" || a == "--version" {
			if i+1 < len(rest) {
				flagVer = rest[i+1]
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "--version=") {
			flagVer = strings.TrimPrefix(a, "--version=")
			continue
		}
		if strings.HasPrefix(a, "-") {
			if skipValueFlags[a] {
				i++
			}
			continue
		}
		specs = append(specs, a)
	}
	for _, s := range specs {
		if isLocalOrURLSpec(s) || strings.HasSuffix(s, ".gem") {
			continue
		}
		ver := ""
		if len(specs) == 1 && isPinnedExactVersion(flagVer) {
			ver = flagVer
		}
		res.Targets = append(res.Targets, Target{Ecosystem: "gem", Name: s, Version: ver, RawSpec: s})
	}
	return res
}

func parseComposer(args []string) ParseResult {
	res := ParseResult{Manager: "composer"}
	if len(args) == 0 || !strings.EqualFold(args[0], "require") {
		return res
	}
	res.IsInstall = true

	for _, spec := range consumePositionalArgs(args[1:], map[string]bool{"-d": true, "--working-dir": true}) {
		if spec == "php" || strings.HasPrefix(spec, "ext-") || strings.HasPrefix(spec, "lib-") {
			continue
		}
		pkgPart, rawVer, hasVer := strings.Cut(spec, ":")
		vendor, pkg, ok := strings.Cut(pkgPart, "/")
		if !ok || vendor == "" || pkg == "" {
			continue
		}
		ver := ""
		if hasVer && isPinnedExactVersion(strings.TrimPrefix(rawVer, "v")) {
			ver = rawVer
		}
		res.Targets = append(res.Targets, Target{
			Ecosystem: "composer",
			Namespace: strings.ToLower(vendor),
			Name:      strings.ToLower(pkg),
			Version:   ver,
			RawSpec:   spec,
		})
	}
	return res
}

func parseDartPub(bin string, args []string) ParseResult {
	res := ParseResult{Manager: bin}
	if len(args) < 2 || !strings.EqualFold(args[0], "pub") || !strings.EqualFold(args[1], "add") {
		return res
	}
	res.IsInstall = true

	for _, spec := range consumePositionalArgs(args[2:], map[string]bool{"-C": true, "--directory": true}) {
		clean := strings.TrimPrefix(spec, "dev:")
		clean = strings.TrimPrefix(clean, "override:")
		name, rawVer, hasVer := strings.Cut(clean, ":")
		if name == "" || strings.ContainsAny(name, "/\\") {
			continue
		}
		ver := ""
		if hasVer && isPinnedExactVersion(rawVer) {
			ver = rawVer
		}
		res.Targets = append(res.Targets, Target{Ecosystem: "pub", Name: strings.ToLower(name), Version: ver, RawSpec: spec})
	}
	return res
}

func parseBrew(args []string) ParseResult {
	res := ParseResult{Manager: "brew"}
	if len(args) == 0 {
		return res
	}
	sub := ""
	subIdx := -1
	for i, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		sub = strings.ToLower(a)
		subIdx = i
		break
	}
	switch sub {
	case "install", "reinstall", "upgrade":
		res.IsInstall = true
	default:
		return res
	}

	isCask := false
	var specs []string
	for _, a := range args[subIdx+1:] {
		if a == "--cask" || a == "--casks" {
			isCask = true
			continue
		}
		if a == "--formula" || a == "--formulae" {
			isCask = false
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		specs = append(specs, a)
	}

	for _, spec := range specs {
		if strings.HasSuffix(strings.ToLower(spec), ".rb") || strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../") || strings.HasPrefix(spec, "/") {
			res.Targets = append(res.Targets, Target{
				Ecosystem:        "homebrew",
				Name:             strings.TrimSuffix(filepath.Base(spec), ".rb"),
				RawSpec:          spec,
				LocalFormulaPath: spec,
				IsCask:           isCask,
			})
			continue
		}
		segs := strings.Split(spec, "/")
		switch len(segs) {
		case 1:
			res.Targets = append(res.Targets, Target{
				Ecosystem: "homebrew",
				Name:      segs[0],
				RawSpec:   spec,
				IsCask:    isCask,
			})
		case 3:
			tap := strings.ToLower(segs[0] + "/" + segs[1])
			caskFlag := isCask || tap == "homebrew/cask"
			t := Target{
				Ecosystem: "homebrew",
				Name:      segs[2],
				RawSpec:   spec,
				IsCask:    caskFlag,
			}
			if tap != "homebrew/core" && tap != "homebrew/cask" {
				t.Tap = tap
			}
			res.Targets = append(res.Targets, t)
		}
	}
	return res
}

func parseNpx(args []string) ParseResult {
	res := ParseResult{Manager: "npx"}
	if len(args) == 0 {
		return res
	}
	res.IsInstall = true

	skipValueFlags := map[string]bool{
		"-c": true, "--call": true, "--cache": true, "--node-options": true,
		"--registry": true, "--shell": true, "--userconfig": true,
		"--workspace": true, "-w": true,
	}

	var pkgSpecs []string
	var mainCmd string
	inExecScript := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) && mainCmd == "" && !inExecScript {
				mainCmd = args[i+1]
			}
			break
		}
		if a == "-p" || a == "--package" {
			if i+1 < len(args) {
				pkgSpecs = append(pkgSpecs, args[i+1])
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "--package=") {
			pkgSpecs = append(pkgSpecs, strings.TrimPrefix(a, "--package="))
			continue
		}
		if a == "-c" || a == "--call" {
			inExecScript = true
			if i+1 < len(args) {
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "-") {
			if skipValueFlags[strings.ToLower(a)] {
				i++
			}
			continue
		}
		// Only the first positional token before sub-arguments identifies the npx package;
		// subsequent tokens are arguments passed to the executed binary (unless -p is explicit).
		if mainCmd == "" && !inExecScript {
			mainCmd = a
		}
		break
	}

	if len(pkgSpecs) == 0 && mainCmd != "" {
		pkgSpecs = append(pkgSpecs, mainCmd)
	}
	for _, spec := range pkgSpecs {
		if t, ok := parseNPMSpec(spec); ok {
			t.IsEphemeralExec = true
			t.IsMCPOrAgent = isMCPPackageName(t.Namespace, t.Name)
			res.Targets = append(res.Targets, t)
		}
	}
	return res
}

func parseUvx(bin string, args []string) ParseResult {
	res := ParseResult{Manager: bin}
	if len(args) == 0 {
		return res
	}
	res.IsInstall = true

	skipValueFlags := map[string]bool{
		"-p": true, "--python": true, "-i": true, "--index-url": true,
		"--extra-index-url": true, "--index": true, "--default-index": true,
		"--find-links": true, "-f": true, "--cache-dir": true, "--config-file": true,
		"--env-file": true, "-C": true, "--directory": true,
	}

	var specs []string
	var hasFrom bool
	var mainTool string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) && mainTool == "" {
				mainTool = args[i+1]
			}
			break
		}
		if a == "--from" {
			if i+1 < len(args) {
				hasFrom = true
				specs = append(specs, args[i+1])
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "--from=") {
			hasFrom = true
			specs = append(specs, strings.TrimPrefix(a, "--from="))
			continue
		}
		if a == "--with" {
			if i+1 < len(args) {
				specs = append(specs, args[i+1])
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "--with=") {
			specs = append(specs, strings.TrimPrefix(a, "--with="))
			continue
		}
		if a == "--with-requirements" {
			if i+1 < len(args) {
				res.ManifestFiles = append(res.ManifestFiles, args[i+1])
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "--with-requirements=") {
			res.ManifestFiles = append(res.ManifestFiles, strings.TrimPrefix(a, "--with-requirements="))
			continue
		}
		if strings.HasPrefix(a, "-") {
			if skipValueFlags[strings.ToLower(a)] || skipValueFlags[a] {
				i++
			}
			continue
		}
		if mainTool == "" {
			mainTool = a
		}
		// Once the primary tool is reached, remaining args belong to that tool.
		break
	}

	if !hasFrom && mainTool != "" {
		specs = append([]string{mainTool}, specs...)
	}
	for _, spec := range specs {
		if t, ok := parsePyPISpec(spec); ok {
			t.IsEphemeralExec = true
			t.IsMCPOrAgent = isMCPPackageName("", t.Name)
			res.Targets = append(res.Targets, t)
		}
	}
	return res
}

func isMCPPackageName(namespace, name string) bool {
	combined := strings.ToLower(strings.TrimSpace(namespace + "/" + name))
	return strings.Contains(combined, "modelcontextprotocol") ||
		strings.Contains(combined, "mcp-") ||
		strings.Contains(combined, "-mcp") ||
		strings.HasPrefix(strings.ToLower(name), "mcp")
}

func consumePositionalArgs(args []string, skipValueFlags map[string]bool) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			out = append(out, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") {
			if skipValueFlags[strings.ToLower(a)] {
				i++
			}
			continue
		}
		out = append(out, a)
	}
	return out
}

func isLocalPathSpec(spec string) bool {
	s := strings.TrimSpace(spec)
	return s == "" ||
		s == "." ||
		strings.HasPrefix(s, "./") ||
		strings.HasPrefix(s, "../") ||
		strings.HasPrefix(s, "/") ||
		strings.HasPrefix(strings.ToLower(s), "file:")
}

func isRemoteURLOrGitSpec(spec string) bool {
	s := strings.TrimSpace(spec)
	lower := strings.ToLower(s)
	return strings.Contains(lower, "://") ||
		strings.HasPrefix(lower, "git+") ||
		strings.HasPrefix(lower, "github:") ||
		strings.HasPrefix(lower, "gitlab:") ||
		strings.HasPrefix(lower, "bitbucket:")
}

func isLocalOrURLSpec(spec string) bool {
	return isLocalPathSpec(spec) || isRemoteURLOrGitSpec(spec)
}

func isPinnedExactVersion(v string) bool {
	if v == "" {
		return false
	}
	if strings.EqualFold(v, "latest") || strings.EqualFold(v, "next") || strings.EqualFold(v, "canary") || strings.EqualFold(v, "none") {
		return false
	}
	if strings.ContainsAny(v, "^~><*=| ,()[]") {
		return false
	}
	return reExactSemver.MatchString(v)
}
