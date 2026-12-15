package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

const maxRegistryMetaBytes = 2 << 20

// Resolver resolves unpinned package versions against official registries and inspects Homebrew formulas.
type Resolver struct {
	HTTPClient   *http.Client
	NPMRegistry  string
	PyPIRegistry string
	GoProxy      string
	CratesAPI    string
	RubyGemsAPI  string
	PackagistAPI string
	PubAPI       string
	HomebrewAPI  string
}

// NewResolver builds a Resolver targeting official public HTTPS registries.
func NewResolver(hc *http.Client) *Resolver {
	if hc == nil {
		hc = &http.Client{Timeout: 8 * time.Second}
	}
	return &Resolver{
		HTTPClient:   hc,
		NPMRegistry:  "https://registry.npmjs.org",
		PyPIRegistry: "https://pypi.org",
		GoProxy:      "https://proxy.golang.org",
		CratesAPI:    "https://crates.io",
		RubyGemsAPI:  "https://rubygems.org",
		PackagistAPI: "https://repo.packagist.org",
		PubAPI:       "https://pub.dev",
		HomebrewAPI:  "https://formulae.brew.sh",
	}
}

// ResolvePURL resolves any unpinned Target.Version and returns its canonical LibSentra PURL.
func (r *Resolver) ResolvePURL(ctx context.Context, t Target) (string, error) {
	if t.Ecosystem == "" || t.Name == "" {
		return "", errors.New("incomplete guard target")
	}
	ver := strings.TrimSpace(t.Version)
	if ver == "" {
		var err error
		ver, err = r.resolveLatestVersion(ctx, t)
		if err != nil {
			return "", err
		}
	}
	return buildPURL(t, ver), nil
}

func buildPURL(t Target, ver string) string {
	switch t.Ecosystem {
	case "npm":
		if t.Namespace != "" {
			return fmt.Sprintf("pkg:npm/%%40%s/%s@%s",
				strings.TrimPrefix(t.Namespace, "@"), url.PathEscape(t.Name), url.PathEscape(ver))
		}
		return fmt.Sprintf("pkg:npm/%s@%s", url.PathEscape(t.Name), url.PathEscape(ver))
	case "golang", "composer":
		return fmt.Sprintf("pkg:%s/%s/%s@%s", t.Ecosystem, t.Namespace, t.Name, url.PathEscape(ver))
	default:
		return fmt.Sprintf("pkg:%s/%s@%s", t.Ecosystem, url.PathEscape(t.Name), url.PathEscape(ver))
	}
}

func (r *Resolver) resolveLatestVersion(ctx context.Context, t Target) (string, error) {
	switch t.Ecosystem {
	case "npm":
		name := t.Name
		if t.Namespace != "" {
			name = t.Namespace + "/" + t.Name
		}
		var doc struct {
			Version string `json:"version"`
		}
		if err := r.getJSON(ctx, strings.TrimRight(r.NPMRegistry, "/")+"/"+name+"/latest", &doc); err != nil {
			return "", err
		}
		if doc.Version == "" {
			return "", fmt.Errorf("npm latest missing version for %s", name)
		}
		return doc.Version, nil

	case "pypi":
		var doc struct {
			Info struct {
				Version string `json:"version"`
			} `json:"info"`
		}
		if err := r.getJSON(ctx, strings.TrimRight(r.PyPIRegistry, "/")+"/pypi/"+url.PathEscape(t.Name)+"/json", &doc); err != nil {
			return "", err
		}
		if doc.Info.Version == "" {
			return "", fmt.Errorf("pypi metadata missing version for %s", t.Name)
		}
		return doc.Info.Version, nil

	case "golang":
		mod := t.Namespace + "/" + t.Name
		escaped := escapeGoBang(mod)
		var doc struct {
			Version string `json:"Version"`
		}
		if err := r.getJSON(ctx, strings.TrimRight(r.GoProxy, "/")+"/"+escaped+"/@latest", &doc); err != nil {
			return "", err
		}
		if doc.Version == "" {
			return "", fmt.Errorf("go proxy missing @latest version for %s", mod)
		}
		return doc.Version, nil

	case "cargo":
		var doc struct {
			Crate struct {
				MaxStable string `json:"max_stable_version"`
				MaxVer    string `json:"max_version"`
			} `json:"crate"`
		}
		if err := r.getJSON(ctx, strings.TrimRight(r.CratesAPI, "/")+"/api/v1/crates/"+url.PathEscape(t.Name), &doc); err != nil {
			return "", err
		}
		ver := doc.Crate.MaxStable
		if ver == "" {
			ver = doc.Crate.MaxVer
		}
		if ver == "" {
			return "", fmt.Errorf("crates.io missing version for %s", t.Name)
		}
		return ver, nil

	case "gem":
		var doc struct {
			Version string `json:"version"`
		}
		if err := r.getJSON(ctx, strings.TrimRight(r.RubyGemsAPI, "/")+"/api/v1/gems/"+url.PathEscape(t.Name)+".json", &doc); err != nil {
			return "", err
		}
		if doc.Version == "" {
			return "", fmt.Errorf("rubygems missing version for %s", t.Name)
		}
		return doc.Version, nil

	case "composer":
		key := t.Namespace + "/" + t.Name
		var doc struct {
			Packages map[string][]struct {
				Version string `json:"version"`
			} `json:"packages"`
		}
		if err := r.getJSON(ctx, strings.TrimRight(r.PackagistAPI, "/")+"/p2/"+key+".json", &doc); err != nil {
			return "", err
		}
		items := doc.Packages[key]
		if len(items) == 0 || items[0].Version == "" {
			return "", fmt.Errorf("packagist missing version for %s", key)
		}
		return items[0].Version, nil

	case "pub":
		var doc struct {
			Latest struct {
				Version string `json:"version"`
			} `json:"latest"`
		}
		if err := r.getJSON(ctx, strings.TrimRight(r.PubAPI, "/")+"/api/packages/"+url.PathEscape(t.Name), &doc); err != nil {
			return "", err
		}
		if doc.Latest.Version == "" {
			return "", fmt.Errorf("pub.dev missing latest version for %s", t.Name)
		}
		return doc.Latest.Version, nil

	default:
		return "", fmt.Errorf("unsupported ecosystem %q for version resolution", t.Ecosystem)
	}
}

// HomebrewReport captures supply-chain checks for a Homebrew formula, cask, tap, or local .rb file.
type HomebrewReport struct {
	Target   string
	Verdict  string // NO_MALWARE_DETECTED | SUSPICIOUS | MALICIOUS
	Summary  string
	Tap      string
	Download string
}

var (
	reCurlPipeSh   = regexp.MustCompile(`(?i)\b(curl|wget)\b[^\n|]{0,200}\|\s*(sh|bash|zsh)\b`)
	reBase64Exec   = regexp.MustCompile(`(?i)base64\s+(-d|--decode)\b[^\n|]{0,120}\|\s*(sh|bash|python|ruby|perl)\b`)
	reDevTCPShell  = regexp.MustCompile(`/dev/tcp/\d+\.\d+\.\d+\.\d+`)
	reOsascriptPwd = regexp.MustCompile(`(?i)osascript[^\n]{0,180}(password|keychain|hidden\s+answer)`)
	reFormulaURL   = regexp.MustCompile(`(?i)\burl\s+["'](https?://[^"']+)["']`)
)

// InspectHomebrew validates Homebrew installations against official formulae.brew.sh metadata,
// flags unofficial third-party taps, and statically scans local .rb formulas for dropper patterns.
func (r *Resolver) InspectHomebrew(ctx context.Context, t Target) HomebrewReport {
	display := "brew:" + t.Name
	if t.IsCask {
		display = "brew:cask:" + t.Name
	}

	if t.LocalFormulaPath != "" {
		return inspectLocalHomebrewFormula(display, t.LocalFormulaPath)
	}

	if t.Tap != "" {
		return HomebrewReport{
			Target:  "brew:" + t.RawSpec,
			Verdict: "SUSPICIOUS",
			Tap:     t.Tap,
			Summary: fmt.Sprintf("unofficial Homebrew tap %q bypasses Homebrew core review", t.Tap),
		}
	}

	base := strings.TrimRight(r.HomebrewAPI, "/")
	if t.IsCask {
		return r.inspectOfficialCask(ctx, base, t.Name)
	}
	rep, found := r.inspectOfficialFormula(ctx, base, t.Name)
	if found {
		return rep
	}
	// Try cask metadata as fallback (`brew install <cask>` without --cask works in Homebrew too).
	if caskRep := r.inspectOfficialCask(ctx, base, t.Name); caskRep.Verdict != "" {
		return caskRep
	}
	return HomebrewReport{
		Target:  display,
		Verdict: "SUSPICIOUS",
		Summary: fmt.Sprintf("formula/cask %q not found in official formulae.brew.sh index", t.Name),
	}
}

func (r *Resolver) inspectOfficialFormula(ctx context.Context, base, name string) (HomebrewReport, bool) {
	var doc struct {
		Name     string `json:"name"`
		Disabled bool   `json:"disabled"`
		URLs     struct {
			Stable struct {
				URL string `json:"url"`
			} `json:"stable"`
		} `json:"urls"`
	}
	if err := r.getJSON(ctx, base+"/api/formula/"+url.PathEscape(name)+".json", &doc); err != nil {
		return HomebrewReport{}, false
	}
	rep := HomebrewReport{
		Target:   "brew:" + name,
		Verdict:  "NO_MALWARE_DETECTED",
		Download: doc.URLs.Stable.URL,
		Summary:  "verified official Homebrew core formula",
	}
	if doc.Disabled {
		rep.Verdict = "SUSPICIOUS"
		rep.Summary = "official Homebrew formula is marked disabled"
		return rep, true
	}
	if reason, suspicious := suspiciousDownloadURL(doc.URLs.Stable.URL); suspicious {
		rep.Verdict = "SUSPICIOUS"
		rep.Summary = reason
	}
	return rep, true
}

func (r *Resolver) inspectOfficialCask(ctx context.Context, base, name string) HomebrewReport {
	var doc struct {
		Token    string `json:"token"`
		URL      string `json:"url"`
		Disabled bool   `json:"disabled"`
	}
	if err := r.getJSON(ctx, base+"/api/cask/"+url.PathEscape(name)+".json", &doc); err != nil {
		return HomebrewReport{}
	}
	rep := HomebrewReport{
		Target:   "brew:cask:" + name,
		Verdict:  "NO_MALWARE_DETECTED",
		Download: doc.URL,
		Summary:  "verified official Homebrew cask",
	}
	if doc.Disabled {
		rep.Verdict = "SUSPICIOUS"
		rep.Summary = "official Homebrew cask is marked disabled"
		return rep
	}
	if reason, suspicious := suspiciousDownloadURL(doc.URL); suspicious {
		rep.Verdict = "SUSPICIOUS"
		rep.Summary = reason
	}
	return rep
}

func inspectLocalHomebrewFormula(display, filePath string) HomebrewReport {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return HomebrewReport{
			Target:  display,
			Verdict: "SUSPICIOUS",
			Summary: fmt.Sprintf("unable to inspect local formula %q: %v", filePath, err),
		}
	}
	if len(data) > 512<<10 {
		data = data[:512<<10]
	}
	src := string(data)
	switch {
	case reCurlPipeSh.MatchString(src):
		return HomebrewReport{Target: display, Verdict: "MALICIOUS", Summary: "local formula pipes remote curl/wget payload directly to shell"}
	case reBase64Exec.MatchString(src):
		return HomebrewReport{Target: display, Verdict: "MALICIOUS", Summary: "local formula decodes and executes obfuscated base64 payload"}
	case reDevTCPShell.MatchString(src):
		return HomebrewReport{Target: display, Verdict: "MALICIOUS", Summary: "local formula contains /dev/tcp reverse shell indicator"}
	case reOsascriptPwd.MatchString(src):
		return HomebrewReport{Target: display, Verdict: "SUSPICIOUS", Summary: "local formula invokes osascript password/keychain prompt"}
	}
	for _, m := range reFormulaURL.FindAllStringSubmatch(src, -1) {
		if len(m) >= 2 {
			if reason, suspicious := suspiciousDownloadURL(m[1]); suspicious {
				return HomebrewReport{Target: display, Verdict: "SUSPICIOUS", Download: m[1], Summary: reason}
			}
		}
	}
	return HomebrewReport{
		Target:  display,
		Verdict: "SUSPICIOUS",
		Summary: "local custom Ruby formula bypasses official Homebrew review; inspect source carefully",
	}
}

func suspiciousDownloadURL(rawURL string) (string, bool) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return "", false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Sprintf("unparseable download URL %q", rawURL), true
	}
	if strings.EqualFold(u.Scheme, "http") {
		return fmt.Sprintf("formula uses insecure plaintext http:// download URL (%s)", u.Hostname()), true
	}
	host := strings.ToLower(u.Hostname())
	if net.ParseIP(host) != nil {
		return fmt.Sprintf("formula downloads binary directly from raw IP address (%s)", host), true
	}
	for _, risky := range []string{"pastebin.com", "bit.ly", "tinyurl.com", "transfer.sh", "0x0.st", "ngrok.io", "ngrok-free.app"} {
		if host == risky || strings.HasSuffix(host, "."+risky) {
			return fmt.Sprintf("formula references high-risk paste/tunnel host (%s)", host), true
		}
	}
	return "", false
}

func escapeGoBang(mod string) string {
	var b strings.Builder
	b.Grow(len(mod))
	for i := 0; i < len(mod); i++ {
		c := mod[i]
		if c >= 'A' && c <= 'Z' {
			b.WriteByte('!')
			b.WriteByte(c + ('a' - 'A'))
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func (r *Resolver) getJSON(ctx context.Context, rawURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "LibSentra-Guard/1.0")
	resp, err := r.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRegistryMetaBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxRegistryMetaBytes {
		return errors.New("registry metadata response exceeded limit")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("registry metadata HTTP %d for %s", resp.StatusCode, rawURL)
	}
	return json.Unmarshal(body, out)
}
