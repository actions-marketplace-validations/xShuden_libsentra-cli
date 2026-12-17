package cli

import (
	"archive/tar"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xShuden/libsentra-cli/internal/api"
)

func testFactory(u string) clientFactory {
	return func(baseURL, apiKey, version string) (*api.Client, error) {
		return api.NewClient(u, apiKey, version)
	}
}

func TestScanDirectoryAndPolicyExitCodes(t *testing.T) {
	work := t.TempDir()
	t.Chdir(work)
	lockPath := filepath.Join(work, "package-lock.json")
	if err := os.WriteFile(lockPath, []byte(`{"name":"demo","lockfileVersion":3}`), 0o644); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/batch/manifest" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer ls_live_test" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("format") == "sarif" {
			_, _ = w.Write([]byte(`{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"LibSentra"}},"results":[{"ruleId":"libsentra/malicious-package","level":"error","properties":{"purl":"pkg:npm/evil@1.0.0","verdict":"MALICIOUS"}}]}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"filename":"package-lock.json","summary":{"total_dependencies":1,"analyzed":1,"malicious":1,"highest_verdict":"MALICIOUS","overall_policy":"BLOCK"},"dependencies":[{"purl":"pkg:npm/evil@1.0.0","ecosystem":"npm","status":"analyzed","verdict":"MALICIOUS","policy_decision":"BLOCK"}]}`))
	}))
	defer srv.Close()

	// Unauthenticated / invalid token returns ExitAuthOrQuota (4).
	var out, errBuf bytes.Buffer
	code := runWithFactory([]string{"--key", "bad", "scan", "."}, BuildInfo{Version: "1.0.0"}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if code != ExitAuthOrQuota {
		t.Fatalf("unauth scan code = %d, want %d (stderr=%s)", code, ExitAuthOrQuota, errBuf.String())
	}

	// Malicious finding with SARIF file output inside workspace returns ExitPolicyFailed (3) and writes SARIF.
	sarifOut := "libsentra.sarif"
	out.Reset()
	errBuf.Reset()
	code = runWithFactory([]string{"--key", "ls_live_test", "scan", "--format", "sarif", "--out", sarifOut, "."}, BuildInfo{Version: "1.0.0"}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if code != ExitPolicyFailed {
		t.Fatalf("malicious scan code = %d, want %d (stderr=%s)", code, ExitPolicyFailed, errBuf.String())
	}
	rawSarif, err := os.ReadFile(filepath.Join(work, sarifOut))
	if err != nil || !strings.Contains(string(rawSarif), "libsentra/malicious-package") {
		t.Fatalf("expected SARIF output written to %s, err=%v", sarifOut, err)
	}

	// Config ignore_purls suppresses malicious exit code -> returns ExitOK (0).
	cfgPath := ".libsentra.json"
	cfgRaw, _ := json.Marshal(projectConfig{IgnorePURLs: []string{"pkg:npm/evil@1.0.0"}})
	if err := os.WriteFile(filepath.Join(work, cfgPath), cfgRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = runWithFactory([]string{"--config", cfgPath, "--key", "ls_live_test", "scan", "--format", "markdown", "."}, BuildInfo{Version: "1.0.0"}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if code != ExitOK {
		t.Fatalf("ignored PURL scan code = %d, want %d (stderr=%s)", code, ExitOK, errBuf.String())
	}
	if !strings.Contains(out.String(), "LibSentra Supply-Chain Scan Summary") {
		t.Fatalf("expected markdown output, got:\n%s", out.String())
	}
}

func TestDiffEscalationAndWatchlistComposer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/diff":
			_, _ = w.Write([]byte(`{"status":"compared","from_purl":"pkg:npm/foo@1.0.0","to_purl":"pkg:npm/foo@1.0.1","from_verdict":"NO_MALWARE_DETECTED","to_verdict":"SUSPICIOUS","verdict_escalated":true,"summary":"Escalated"}`))
		case "/api/v1/watchlists":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if body["ecosystem"] != "composer" {
				t.Fatalf("watchlist ecosystem = %q, want composer", body["ecosystem"])
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"status":"created"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	code := runWithFactory([]string{"--key", "ls_live_test", "diff", "--fail-on-escalation", "pkg:npm/foo@1.0.0", "pkg:npm/foo@1.0.1"}, BuildInfo{}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if code != ExitPolicyFailed {
		t.Fatalf("diff escalation code = %d, want %d (stderr=%s)", code, ExitPolicyFailed, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = runWithFactory([]string{"--key", "ls_live_test", "watchlist", "add", "php", "symfony/console", "https://hooks.example/wl"}, BuildInfo{}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if code != ExitOK {
		t.Fatalf("watchlist add php code = %d, want 0 (stderr=%s)", code, errBuf.String())
	}

	if gotEco, ok := normalizeEcosystem("dart"); !ok || gotEco != "pub" {
		t.Fatalf("normalizeEcosystem(dart) = (%q, %v), want (\"pub\", true)", gotEco, ok)
	}
	if gotEco, ok := normalizeEcosystem("flutter"); !ok || gotEco != "pub" {
		t.Fatalf("normalizeEcosystem(flutter) = (%q, %v), want (\"pub\", true)", gotEco, ok)
	}

	// Non-HTTPS webhook URL must be rejected before making a request.
	out.Reset()
	errBuf.Reset()
	code = runWithFactory([]string{"--key", "ls_live_test", "watchlist", "add", "npm", "lodash", "http://hooks.example/wl"}, BuildInfo{}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if code != ExitUsage {
		t.Fatalf("http webhook code = %d, want ExitUsage (%d), stderr=%s", code, ExitUsage, errBuf.String())
	}
}

func TestPathTraversalSymlinkAndUploadGuards(t *testing.T) {
	outside := t.TempDir()
	outsideSecret := filepath.Join(outside, "secret.json")
	if err := os.WriteFile(outsideSecret, []byte(`{"name":"outside"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	outsideOut := filepath.Join(outside, "escaped.sarif")

	work := t.TempDir()
	t.Chdir(work)

	if err := os.WriteFile(filepath.Join(work, "requirements.txt"), []byte("requests==2.32.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	symIn := filepath.Join(work, "link.txt")
	if err := os.Symlink(outsideSecret, symIn); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	symOut := filepath.Join(work, "outlink.sarif")
	if err := os.Symlink(outsideOut, symOut); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"filename":"requirements.txt","summary":{"total_dependencies":1,"clean":1,"overall_policy":"ALLOW"},"dependencies":[{"purl":"pkg:pypi/requests@2.32.3","ecosystem":"pypi","status":"analyzed","verdict":"NO_MALWARE_DETECTED","policy_decision":"ALLOW"}]}`))
	}))
	defer srv.Close()

	// --out escaping workspace or targeting symlink must fail cleanly without writing outside.
	for _, outTarget := range []string{"../escaped.sarif", outsideOut, symOut} {
		var out, errBuf bytes.Buffer
		code := runWithFactory([]string{"--key", "ls_live_test", "--out", outTarget, "manifest", "requirements.txt"}, BuildInfo{}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
		if code == ExitOK {
			t.Fatalf("expected --out %q to be rejected", outTarget)
		}
		if _, err := os.Stat(outsideOut); err == nil {
			t.Fatalf("file was written outside workspace at %s", outsideOut)
		}
	}

	// Input manifest escaping workspace or symlink must fail.
	for _, inTarget := range []string{outsideSecret, symIn, "../secret.json"} {
		var out, errBuf bytes.Buffer
		code := runWithFactory([]string{"--key", "ls_live_test", "manifest", inTarget}, BuildInfo{}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
		if code == ExitOK {
			t.Fatalf("expected manifest %q to be rejected", inTarget)
		}
	}

	// Upload escaping workspace or symlink must fail.
	for _, upTarget := range []string{outsideSecret, symIn} {
		var out, errBuf bytes.Buffer
		code := runWithFactory([]string{"--key", "ls_live_test", "upload", "npm", upTarget}, BuildInfo{}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
		if code == ExitOK {
			t.Fatalf("expected upload %q to be rejected", upTarget)
		}
	}

	// Config escaping workspace or symlink must fail with ExitUsage.
	for _, cfgTarget := range []string{outsideSecret, symIn} {
		var out, errBuf bytes.Buffer
		code := runWithFactory([]string{"--config", cfgTarget, "--key", "ls_live_test", "lookup", "pkg:npm/lodash@4.17.21"}, BuildInfo{}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
		if code != ExitUsage {
			t.Fatalf("expected config %q to return ExitUsage, got %d (%s)", cfgTarget, code, errBuf.String())
		}
	}
}

func TestEncryptedCredentialsCorruptWarningAndLogout(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("HOME", cfgHome)

	const secretKey = "ls_live_top_secret_value_123"
	path, err := saveCredentials(credentialsFile{
		APIKey:    secretKey,
		APIURL:    "https://libsentra.com",
		Email:     "dev@example.com",
		UpdatedAt: "2026-12-09T00:00:00Z",
	})
	if err != nil {
		t.Fatalf("saveCredentials failed: %v", err)
	}

	rawOnDisk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawOnDisk), secretKey) {
		t.Fatal("credentials.json must NOT store API key in plaintext")
	}

	loaded, legacy, err := loadCredentials()
	if err != nil || legacy || loaded.APIKey != secretKey {
		t.Fatalf("loadCredentials = (%+v, legacy=%v, err=%v)", loaded, legacy, err)
	}

	// Logout removes stored credentials and prints server revocation notice.
	var out, errBuf bytes.Buffer
	code := runWithFactory([]string{"auth", "logout"}, BuildInfo{}, strings.NewReader(""), &out, &errBuf, testFactory("https://libsentra.com"))
	if code != ExitOK || !strings.Contains(out.String(), "libsentra.com/account") {
		t.Fatalf("logout code=%d, out=%q, err=%q", code, out.String(), errBuf.String())
	}

	// Corrupt credentials file produces a visible warning on stderr.
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	_ = runWithFactory([]string{"lookup", "pkg:npm/lodash@4.17.21"}, BuildInfo{}, strings.NewReader(""), &out, &errBuf, testFactory("https://libsentra.com"))
	if !strings.Contains(errBuf.String(), "warning: could not read stored credentials") {
		t.Fatalf("expected corrupt credential warning on stderr, got: %s", errBuf.String())
	}
}

func TestUsageErrorsPrintedToStderr(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("HOME", cfgHome)
	t.Setenv("LIBSENTRA_API_KEY", "")

	// 1. Missing API key on lookup must print clear error and exit ExitUsage.
	var out, errBuf bytes.Buffer
	code := runWithFactory([]string{"lookup", "pkg:npm/lodash@4.17.21"}, BuildInfo{}, strings.NewReader(""), &out, &errBuf, testFactory("https://libsentra.com"))
	if code != ExitUsage || !strings.Contains(errBuf.String(), "error: API key required") {
		t.Fatalf("lookup missing key: code=%d, err=%q", code, errBuf.String())
	}

	// 2. Missing API key on scan . must print clear error and exit ExitUsage.
	out.Reset()
	errBuf.Reset()
	code = runWithFactory([]string{"scan", "."}, BuildInfo{}, strings.NewReader(""), &out, &errBuf, testFactory("https://libsentra.com"))
	if code != ExitUsage || !strings.Contains(errBuf.String(), "error: API key required") {
		t.Fatalf("scan missing key: code=%d, err=%q", code, errBuf.String())
	}

	// 3. Invalid subcommand flag value must print descriptive error and exit ExitUsage.
	out.Reset()
	errBuf.Reset()
	code = runWithFactory([]string{"scan", "--format", "bogus", "--key", "ls_live_test", "pkg:npm/lodash@4.17.21"}, BuildInfo{}, strings.NewReader(""), &out, &errBuf, testFactory("https://libsentra.com"))
	if code != ExitUsage || !strings.Contains(errBuf.String(), "error: ") {
		t.Fatalf("scan invalid format: code=%d, err=%q", code, errBuf.String())
	}

	// 4. Bare errUsage must print usage line without duplicating "error: usage error".
	out.Reset()
	errBuf.Reset()
	code = runWithFactory([]string{"lookup"}, BuildInfo{}, strings.NewReader(""), &out, &errBuf, testFactory("https://libsentra.com"))
	if code != ExitUsage || !strings.Contains(errBuf.String(), "usage: libsentra lookup") || strings.Contains(errBuf.String(), "error: usage error") {
		t.Fatalf("bare errUsage: code=%d, err=%q", code, errBuf.String())
	}
}

func TestScanSBOMCycloneDXOutputAndPolicy(t *testing.T) {
	ws := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(ws); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	bomPath := filepath.Join(ws, "bom.json")
	if err := os.WriteFile(bomPath, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"evil","version":"1.0.0","purl":"pkg:npm/evil@1.0.0"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}

	var gotFormat string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/batch/manifest" {
			gotFormat = r.URL.Query().Get("format")
			w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
			_, _ = w.Write([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"bom-ref":"pkg:npm/evil@1.0.0","purl":"pkg:npm/evil@1.0.0","properties":[{"name":"libsentra:verdict","value":"MALICIOUS"}]}],"vulnerabilities":[{"id":"LIBSENTRA-1","analysis":{"state":"exploitable"},"affects":[{"ref":"pkg:npm/evil@1.0.0"}]}]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	code := runWithFactory([]string{"scan", "--key", "ls_live_test", "--format", "cyclonedx", "--out", "out.cdx.json", "bom.json"}, BuildInfo{Version: "1.0.0"}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if code != ExitPolicyFailed {
		t.Fatalf("expected ExitPolicyFailed (3), got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	if gotFormat != "cyclonedx" {
		t.Fatalf("API format query = %q, want cyclonedx", gotFormat)
	}
	written, err := os.ReadFile(filepath.Join(ws, "out.cdx.json"))
	if err != nil || !strings.Contains(string(written), `"bomFormat": "CycloneDX"`) {
		t.Fatalf("expected CycloneDX output file, err=%v content=%s", err, written)
	}
}

func TestCredentialsV3EnvelopeAADTampersAndMigration(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("HOME", cfgHome)

	const secretKey = "ls_live_v3_secret_987"
	path, err := saveCredentials(credentialsFile{
		APIKey:    secretKey,
		APIURL:    "https://libsentra.com",
		Email:     "dev@example.com",
		UpdatedAt: "2026-12-14T00:00:00Z",
	})
	if err != nil {
		t.Fatalf("saveCredentials: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var env credentialsEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	if env.Version != credEnvelopeVersion {
		t.Fatalf("version = %d, want %d", env.Version, credEnvelopeVersion)
	}

	// Tampering api_url must fail GCM AAD authentication.
	env.APIURL = "https://evil.example.com"
	tampered, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadCredentials(); err == nil {
		t.Fatal("expected AAD mismatch error after tampering api_url")
	}

	// Legacy v2 envelope must still load and auto-upgrade to v3.
	dir := filepath.Dir(path)
	masterRaw, err := os.ReadFile(localKeyPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	master, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(masterRaw)))
	if err != nil {
		t.Fatal(err)
	}
	salt := make([]byte, credSaltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		t.Fatal(err)
	}
	v2Key := deriveAESKeyLegacyV2(master, salt)
	block, err := aes.NewCipher(v2Key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatal(err)
	}
	ct := gcm.Seal(nil, nonce, []byte("ls_live_legacy_v2"), nil)
	v2Env := credentialsEnvelope{
		Version:   legacyV2EnvelopeVersion,
		Salt:      base64.StdEncoding.EncodeToString(salt),
		Nonce:     base64.StdEncoding.EncodeToString(nonce),
		EncAPIKey: base64.StdEncoding.EncodeToString(ct),
		APIURL:    "https://libsentra.com",
	}
	v2Raw, err := json.Marshal(v2Env)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, v2Raw, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, legacy, err := loadCredentials()
	if err != nil || legacy || loaded.APIKey != "ls_live_legacy_v2" {
		t.Fatalf("v2 load = (%+v, legacy=%v, err=%v)", loaded, legacy, err)
	}
	afterV2Raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var upgraded credentialsEnvelope
	if err := json.Unmarshal(afterV2Raw, &upgraded); err != nil || upgraded.Version != credEnvelopeVersion {
		t.Fatalf("expected auto-upgrade to v3, got %s (err=%v)", afterV2Raw, err)
	}

	// Legacy plaintext v0 auto-migrates to encrypted v3.
	if err := os.WriteFile(path, []byte(`{"api_key":"ls_live_plain_v0","api_url":"https://libsentra.com"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, legacy, err = loadCredentials()
	if err != nil || legacy || loaded.APIKey != "ls_live_plain_v0" {
		t.Fatalf("plaintext migration = (%+v, legacy=%v, err=%v)", loaded, legacy, err)
	}
	afterPlain, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(afterPlain), "ls_live_plain_v0") {
		t.Fatalf("plaintext key survived migration: %s", afterPlain)
	}

	// Symlink rejection for credentials.json and .key.
	decoy := filepath.Join(t.TempDir(), "decoy")
	if err := os.WriteFile(decoy, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(path)
	if err := os.Symlink(decoy, path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadCredentials(); err == nil {
		t.Fatal("expected symlink credentials.json rejection")
	}
	_ = os.Remove(path)
	if err := os.WriteFile(path, afterPlain, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(localKeyPath(dir))
	if err := os.Symlink(decoy, localKeyPath(dir)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadCredentials(); err == nil {
		t.Fatal("expected symlink .key rejection")
	}
}

func TestManifestAliasRequiresAPIKey(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("HOME", cfgHome)
	t.Setenv("LIBSENTRA_API_KEY", "")

	var out, errBuf bytes.Buffer
	code := runWithFactory([]string{"manifest", "package-lock.json"}, BuildInfo{}, strings.NewReader(""), &out, &errBuf, testFactory("https://libsentra.com"))
	if code != ExitUsage || !strings.Contains(errBuf.String(), "error: API key required") {
		t.Fatalf("manifest missing key: code=%d, err=%q", code, errBuf.String())
	}
}

func TestHelpDoesNotLeakSavedAPIKey(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("HOME", cfgHome)
	const secret = "ls_live_do_not_leak_in_help_999"
	t.Setenv("LIBSENTRA_API_KEY", secret)

	for _, args := range [][]string{{"scan", "--help"}, {"lookup", "--help"}, {"auth", "status", "--help"}} {
		var out, errBuf bytes.Buffer
		_ = runWithFactory(args, BuildInfo{}, strings.NewReader(""), &out, &errBuf, testFactory("https://libsentra.com"))
		combined := out.String() + "\n" + errBuf.String()
		if strings.Contains(combined, secret) {
			t.Fatalf("%v leaked API key in help output: %s", args, combined)
		}
	}
}

func TestAuthStatusRendersDailyAnalysisCap(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("HOME", cfgHome)
	t.Setenv("LIBSENTRA_API_KEY", "ls_live_status_cap_check")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/auth/me" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"account_id":"acct_1","email":"sec@example.com","plan":"paid_2","daily_quota":5000,"daily_analysis_cap":1000,"email_verified":true}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	code := runWithFactory([]string{"auth", "status"}, BuildInfo{}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if code != ExitOK {
		t.Fatalf("auth status code=%d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "DAILY ANALYSIS CAP") || !strings.Contains(out.String(), "1000") {
		t.Fatalf("expected DAILY ANALYSIS CAP and 1000 in output, got:\n%s", out.String())
	}
}

func TestCLIExportSTIXLookupAndMultiManifestMerge(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("HOME", cfgHome)
	t.Setenv("LIBSENTRA_API_KEY", "ls_live_stix_cli_test")

	ws := t.TempDir()
	prevWD, _ := os.Getwd()
	if err := os.Chdir(ws); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(prevWD) }()

	if err := os.WriteFile("requirements.txt", []byte("evil-pkg==1.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("package-lock.json", []byte(`{"name":"demo","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.21"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/stix+json;version=2.1")
		switch r.URL.Path {
		case "/api/v1/lookup":
			_, _ = w.Write([]byte(`{"type":"bundle","id":"bundle--single","objects":[{"type":"software","id":"software--1","name":"lodash","x_libsentra_purl":"pkg:npm/lodash@4.17.21","x_libsentra_verdict":"NO_MALWARE_DETECTED"}]}`))
		case "/api/v1/batch/manifest":
			fn := r.URL.Query().Get("filename")
			if strings.Contains(fn, "requirements.txt") {
				_, _ = w.Write([]byte(`{"type":"bundle","id":"bundle--req","objects":[{"type":"identity","id":"identity--ls"},{"type":"software","id":"software--evil","name":"evil-pkg","x_libsentra_purl":"pkg:pypi/evil-pkg@1.0.0","x_libsentra_verdict":"MALICIOUS"},{"type":"malware","id":"malware--evil","labels":["libsentra:verdict:malicious"]}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"type":"bundle","id":"bundle--pkg","objects":[{"type":"identity","id":"identity--ls"},{"type":"software","id":"software--lodash","name":"lodash","x_libsentra_purl":"pkg:npm/lodash@4.17.21","x_libsentra_verdict":"NO_MALWARE_DETECTED"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var lOut, lErr bytes.Buffer
	lCode := runWithFactory([]string{"--format", "stix", "lookup", "pkg:npm/lodash@4.17.21"}, BuildInfo{}, strings.NewReader(""), &lOut, &lErr, testFactory(srv.URL))
	if lCode != ExitOK || !strings.Contains(lOut.String(), `"id": "bundle--single"`) {
		t.Fatalf("lookup --format stix failed: code=%d err=%q out=%q", lCode, lErr.String(), lOut.String())
	}

	var sOut, sErr bytes.Buffer
	sCode := runWithFactory([]string{"--format", "stix", "scan", "."}, BuildInfo{}, strings.NewReader(""), &sOut, &sErr, testFactory(srv.URL))
	if sCode != ExitPolicyFailed {
		t.Fatalf("scan --format stix code=%d, want %d (err=%q out=%q)", sCode, ExitPolicyFailed, sErr.String(), sOut.String())
	}
	if !strings.Contains(sOut.String(), `"type": "bundle"`) || strings.Count(sOut.String(), `"identity--ls"`) != 1 {
		t.Fatalf("expected deduplicated merged STIX bundle output, got:\n%s", sOut.String())
	}
}

func TestIgnoreRepoConfigAndAPIHostAllowlist(t *testing.T) {
	work := t.TempDir()
	t.Chdir(work)
	if err := os.WriteFile("package-lock.json", []byte(`{"name":"demo","lockfileVersion":3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgRaw, _ := json.Marshal(projectConfig{IgnorePURLs: []string{"pkg:npm/evil@1.0.0"}})
	if err := os.WriteFile(".libsentra.json", cfgRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"filename":"package-lock.json","summary":{"total_dependencies":1,"analyzed":1,"malicious":1,"highest_verdict":"MALICIOUS","overall_policy":"BLOCK"},"dependencies":[{"purl":"pkg:npm/evil@1.0.0","ecosystem":"npm","status":"analyzed","verdict":"MALICIOUS","policy_decision":"BLOCK"}]}`))
	}))
	defer srv.Close()

	// Default mode uses .libsentra.json but emits a clear stderr warning when exclusions/ignores are active.
	var out, errBuf bytes.Buffer
	code := runWithFactory([]string{"--key", "ls_live_test", "scan", "."}, BuildInfo{Version: "0.1.10"}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if code != ExitOK || !strings.Contains(errBuf.String(), "pass --ignore-repo-config") {
		t.Fatalf("expected ExitOK with repo-config warning, got code=%d stderr=%q", code, errBuf.String())
	}

	// --ignore-repo-config prevents repo .libsentra.json from bypassing the policy gate.
	out.Reset()
	errBuf.Reset()
	code = runWithFactory([]string{"--ignore-repo-config", "--key", "ls_live_test", "scan", "."}, BuildInfo{Version: "0.1.10"}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if code != ExitPolicyFailed {
		t.Fatalf("--ignore-repo-config code = %d, want ExitPolicyFailed (%d) stderr=%q", code, ExitPolicyFailed, errBuf.String())
	}

	// LIBSENTRA_ALLOWED_API_HOSTS blocks non-allowlisted origins; non-default origin warns cleanly.
	t.Setenv("LIBSENTRA_ALLOWED_API_HOSTS", "libsentra.com")
	out.Reset()
	errBuf.Reset()
	code = runWithFactory([]string{"--api", "https://evil.example", "--key", "ls_live_test", "scan", "."}, BuildInfo{Version: "0.1.10"}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if code != ExitUsage || !strings.Contains(errBuf.String(), "LIBSENTRA_ALLOWED_API_HOSTS") {
		t.Fatalf("expected ExitUsage for disallowed API host, got code=%d stderr=%q", code, errBuf.String())
	}
	t.Setenv("LIBSENTRA_ALLOWED_API_HOSTS", "")
	out.Reset()
	errBuf.Reset()
	_ = runWithFactory([]string{"--api", "https://staging.example.com", "--key", "ls_live_test", "scan", "."}, BuildInfo{Version: "0.1.10"}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if !strings.Contains(errBuf.String(), "non-default API host") {
		t.Fatalf("expected non-default API host warning on stderr, got %q", errBuf.String())
	}

	// Subcommand --api must also enforce LIBSENTRA_ALLOWED_API_HOSTS (LIBS-SEC-106).
	t.Setenv("LIBSENTRA_ALLOWED_API_HOSTS", "libsentra.com")
	out.Reset()
	errBuf.Reset()
	code = runWithFactory([]string{"--key", "ls_live_test", "scan", "--api", "https://evil.example", "."}, BuildInfo{Version: "0.1.10"}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if code != ExitUsage || !strings.Contains(errBuf.String(), "LIBSENTRA_ALLOWED_API_HOSTS") {
		t.Fatalf("subcommand --api bypass: code=%d stderr=%q", code, errBuf.String())
	}

	// guard init zsh prints shell wrapper functions cleanly.
	t.Setenv("LIBSENTRA_ALLOWED_API_HOSTS", "")
	out.Reset()
	errBuf.Reset()
	code = runWithFactory([]string{"guard", "init", "zsh"}, BuildInfo{Version: "0.1.10"}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if code != ExitOK || !strings.Contains(out.String(), "libsentra guard -- npm") || !strings.Contains(out.String(), "brew()") {
		t.Fatalf("guard init zsh failed: code=%d out=%q stderr=%q", code, out.String(), errBuf.String())
	}

	// mcp subcommand serves JSON-RPC initialize & tools/list cleanly over stdio.
	out.Reset()
	errBuf.Reset()
	mcpIn := strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n")
	code = runWithFactory([]string{"--key", "ls_live_test", "mcp"}, BuildInfo{Version: "0.2.0"}, mcpIn, &out, &errBuf, testFactory(srv.URL))
	if code != ExitOK || !strings.Contains(out.String(), "libsentra-mcp") || !strings.Contains(out.String(), "check_huggingface_model") {
		t.Fatalf("libsentra mcp failed: code=%d out=%q stderr=%q", code, out.String(), errBuf.String())
	}
}

func TestScanImageSPDXOpenVEXAndSBOMAlerts(t *testing.T) {
	work := t.TempDir()
	t.Chdir(work)

	tarPath := filepath.Join(work, "app-image.tar")
	if err := writeSyntheticDockerImageTar(tarPath); err != nil {
		t.Fatalf("write synthetic image tar: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/batch/manifest" && r.URL.Query().Get("format") == "spdx":
			w.Header().Set("Content-Type", "application/ld+json")
			_, _ = w.Write([]byte(`{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[{"type":"software_Package","spdxId":"p1","software_packageUrl":"pkg:npm/lodash@4.17.21"}]}`))
		case r.URL.Path == "/api/v1/batch/manifest" && r.URL.Query().Get("format") == "openvex":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"@context":"https://openvex.dev/ns/v0.2.0","version":1,"statements":[{"status":"not_affected","products":[{"@id":"pkg:npm/lodash@4.17.21"}]}]}`))
		case r.URL.Path == "/api/v1/batch/manifest":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"filename":"container.cdx.json","summary":{"total_dependencies":1,"analyzed":1,"clean":1,"highest_verdict":"NO_MALWARE_DETECTED","overall_policy":"ALLOW"},"dependencies":[{"purl":"pkg:npm/lodash@4.17.21","ecosystem":"npm","status":"analyzed","verdict":"NO_MALWARE_DETECTED","policy_decision":"ALLOW"}]}`))
		case r.URL.Path == "/api/v1/sbom/retroactive-alerts":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"total_snapshots":1,"affected_snapshots":1,"critical_escalations":1,"high_escalations":0,"alerts":[{"snapshot_id":"sbom-1","purl":"pkg:npm/late-worm@1.0.0","severity":"critical"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// scan-image fails with ExitPolicyFailed when IMG-002 (secret in ENV) is detected.
	var out, errBuf bytes.Buffer
	code := runWithFactory([]string{"--key", "ls_live_test", "scan-image", "app-image.tar"}, BuildInfo{Version: "0.2.0"}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if code != ExitPolicyFailed {
		t.Fatalf("scan-image code=%d, want ExitPolicyFailed (%d) out=%q err=%q", code, ExitPolicyFailed, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "IMG-002") || !strings.Contains(out.String(), "IMG-001") {
		t.Fatalf("expected IMG-001 and IMG-002 in scan-image output, got:\n%s", out.String())
	}

	// spdx & openvex formats work cleanly on manifests.
	if err := os.WriteFile("requirements.txt", []byte("requests==2.32.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, fmtName := range []string{"spdx", "openvex"} {
		out.Reset()
		errBuf.Reset()
		code = runWithFactory([]string{"--key", "ls_live_test", "scan", "--format", fmtName, "requirements.txt"}, BuildInfo{Version: "0.2.0"}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
		if code != ExitOK {
			t.Fatalf("scan --format %s code=%d out=%q err=%q", fmtName, code, out.String(), errBuf.String())
		}
	}

	// sbom alerts exits ExitPolicyFailed on critical escalations.
	out.Reset()
	errBuf.Reset()
	code = runWithFactory([]string{"--key", "ls_live_test", "sbom", "alerts"}, BuildInfo{Version: "0.2.0"}, strings.NewReader(""), &out, &errBuf, testFactory(srv.URL))
	if code != ExitPolicyFailed || !strings.Contains(out.String(), "late-worm") {
		t.Fatalf("sbom alerts code=%d want ExitPolicyFailed out=%q err=%q", code, out.String(), errBuf.String())
	}

	// diff --policy strict --fail-on-policy exits ExitPolicyFailed on BLOCK.
	diffSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"compared","from_purl":"pkg:npm/a@1.0.0","to_purl":"pkg:npm/a@1.0.1","from_verdict":"NO_MALWARE_DETECTED","to_verdict":"NO_MALWARE_DETECTED","semver_jump":"patch","semantic_policy_action":"BLOCK","policy_violations":[{"rule_id":"DIFF-002","severity":"high","action":"BLOCK","message":"New install hook"}]}`))
	}))
	defer diffSrv.Close()
	out.Reset()
	errBuf.Reset()
	code = runWithFactory([]string{"--key", "ls_live_test", "diff", "--policy", "strict", "--fail-on-policy", "pkg:npm/a@1.0.0", "pkg:npm/a@1.0.1"}, BuildInfo{Version: "0.2.0"}, strings.NewReader(""), &out, &errBuf, testFactory(diffSrv.URL))
	if code != ExitPolicyFailed || !strings.Contains(out.String(), "DIFF-002") {
		t.Fatalf("diff --fail-on-policy code=%d want ExitPolicyFailed out=%q err=%q", code, out.String(), errBuf.String())
	}

	// ci-comment posts idempotent GitHub PR comment (PATCH when marker exists) and returns ExitPolicyFailed.
	var ghMethod string
	scmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/issues/9/comments"):
			_, _ = w.Write([]byte(`[{"id":777,"body":"<!-- libsentra-pr-guard -->\nold"}]`))
		case (r.Method == http.MethodPatch || r.Method == http.MethodPost) && strings.Contains(r.URL.Path, "/issues/comments/777"):
			ghMethod = r.Method
			_, _ = w.Write([]byte(`{"id":777}`))
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/merge_requests/5/notes"):
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/merge_requests/5/notes"):
			_, _ = w.Write([]byte(`{"id":888}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer scmSrv.Close()

	malScanSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"summary":{"total_dependencies":1,"analyzed":1,"malicious":1,"overall_policy":"BLOCK"},"dependencies":[{"purl":"pkg:pypi/evil@1.0.0","verdict":"MALICIOUS","policy_decision":"BLOCK","overall_score":5,"risk_grade":"F"}]}`))
	}))
	defer malScanSrv.Close()

	t.Setenv("GITHUB_TOKEN", "ghs_test")
	out.Reset()
	errBuf.Reset()
	code = runWithFactory([]string{"--key", "ls_live_test", "ci-comment", "--github-api", scmSrv.URL, "--github-repo", "acme/app", "--pr", "9", "requirements.txt"}, BuildInfo{Version: "0.2.0"}, strings.NewReader(""), &out, &errBuf, testFactory(malScanSrv.URL))
	if code != ExitPolicyFailed || ghMethod != http.MethodPatch || !strings.Contains(out.String(), "<!-- libsentra-pr-guard -->") {
		t.Fatalf("ci-comment GitHub upsert unexpected: code=%d method=%q out=%q err=%q", code, ghMethod, out.String(), errBuf.String())
	}

	// ci-comment --dry-run succeeds on clean response without calling SCM API.
	cleanScanSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"summary":{"total_dependencies":1,"analyzed":1,"clean":1,"overall_policy":"ALLOW"},"dependencies":[{"purl":"pkg:pypi/requests@2.32.3","verdict":"NO_MALWARE_DETECTED","policy_decision":"ALLOW","overall_score":98,"risk_grade":"A"}]}`))
	}))
	defer cleanScanSrv.Close()
	out.Reset()
	errBuf.Reset()
	code = runWithFactory([]string{"--key", "ls_live_test", "ci-comment", "--dry-run", "requirements.txt"}, BuildInfo{Version: "0.2.0"}, strings.NewReader(""), &out, &errBuf, testFactory(cleanScanSrv.URL))
	if code != ExitOK || !strings.Contains(out.String(), "LibSentra Supply-Chain Scan Summary") {
		t.Fatalf("ci-comment dry-run code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func writeSyntheticDockerImageTar(dstPath string) error {
	var layerBuf bytes.Buffer
	ltw := tar.NewWriter(&layerBuf)
	pkgJSON := []byte(`{"name":"lodash","version":"4.17.21"}`)
	if err := ltw.WriteHeader(&tar.Header{Name: "app/node_modules/lodash/package.json", Mode: 0o644, Size: int64(len(pkgJSON)), Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	if _, err := ltw.Write(pkgJSON); err != nil {
		return err
	}
	_ = ltw.Close()

	cfg := []byte(`{"config":{"User":"root","Env":["GITHUB_TOKEN=ghp_1234567890abcdef123456"]}}`)
	man := []byte(`[{"Config":"cfg.json","RepoTags":["acme/demo:1.0"],"Layers":["l1.tar"]}]`)

	f, err := os.Create(dstPath)
	if err != nil {
		return err
	}
	defer f.Close()
	tw := tar.NewWriter(f)
	for _, entry := range []struct {
		name string
		data []byte
	}{
		{"manifest.json", man},
		{"cfg.json", cfg},
		{"l1.tar", layerBuf.Bytes()},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: entry.name, Mode: 0o644, Size: int64(len(entry.data)), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		if _, err := tw.Write(entry.data); err != nil {
			return err
		}
	}
	return tw.Close()
}
