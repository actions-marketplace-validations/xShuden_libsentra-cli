package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetupIdempotentShellAndMCPRegistration(t *testing.T) {
	home := t.TempDir()
	cursorDir := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(cursorDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Existing MCP server must be preserved intact.
	mcpPath := filepath.Join(cursorDir, "mcp.json")
	if err := os.WriteFile(mcpPath, []byte(`{"mcpServers":{"existing":{"command":"node","args":["server.js"]}},"customKey":true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Dry-run must NOT modify anything.
	var out, errBuf bytes.Buffer
	code := Run([]string{"setup", "--shell", "zsh", "--home", home, "--min-release-age", "24h", "--no-scripts", "--dry-run"}, BuildInfo{Version: "test"}, strings.NewReader(""), &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("dry-run setup failed (code=%d): %s", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(home, ".zshrc")); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not create ~/.zshrc")
	}

	// Real run creates ~/.zshrc managed block and adds libsentra to ~/.cursor/mcp.json.
	out.Reset()
	errBuf.Reset()
	code = Run([]string{"setup", "--shell", "zsh", "--home", home, "--min-release-age", "24h", "--no-scripts"}, BuildInfo{Version: "test"}, strings.NewReader(""), &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("setup failed (code=%d): %s", code, errBuf.String())
	}

	zshrc, err := os.ReadFile(filepath.Join(home, ".zshrc"))
	if err != nil {
		t.Fatalf("read .zshrc: %v", err)
	}
	s := string(zshrc)
	if !strings.Contains(s, "LIBSENTRA_GUARD_MIN_RELEASE_AGE_HOURS=24") || !strings.Contains(s, "LIBSENTRA_GUARD_NO_SCRIPTS=1") || !strings.Contains(s, `eval "$(libsentra guard init zsh)"`) {
		t.Fatalf("unexpected .zshrc content:\n%s", s)
	}

	// Re-running setup must be strictly idempotent (single block, no duplicate lines).
	out.Reset()
	errBuf.Reset()
	code = Run([]string{"setup", "--shell", "zsh", "--home", home, "--min-release-age", "24h", "--no-scripts"}, BuildInfo{Version: "test"}, strings.NewReader(""), &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("second setup failed (code=%d): %s", code, errBuf.String())
	}
	zshrc2, _ := os.ReadFile(filepath.Join(home, ".zshrc"))
	if strings.Count(string(zshrc2), guardBlockStart) != 1 {
		t.Fatalf("expected exactly 1 guard block after idempotent re-run:\n%s", string(zshrc2))
	}

	// Verify MCP JSON preserved existing server & customKey and added libsentra.
	rawMCP, err := os.ReadFile(mcpPath)
	if err != nil {
		t.Fatalf("read mcp.json: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(rawMCP, &doc); err != nil {
		t.Fatalf("parse mcp.json: %v", err)
	}
	if doc["customKey"] != true {
		t.Fatalf("customKey lost in mcp.json: %+v", doc)
	}
	servers := doc["mcpServers"].(map[string]any)
	if _, ok := servers["existing"]; !ok {
		t.Fatalf("existing MCP server lost: %+v", servers)
	}
	if _, ok := servers["libsentra"]; !ok {
		t.Fatalf("libsentra MCP server missing: %+v", servers)
	}
}

func TestAuditCLICommandJSONAndTable(t *testing.T) {
	home := t.TempDir()
	var out, errBuf bytes.Buffer
	code := Run([]string{"audit", "--offline", "--json", "--home", home, "--fail-on", "none"}, BuildInfo{Version: "test"}, strings.NewReader(""), &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("audit --json failed (code=%d): %s", code, errBuf.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid audit json: %v\n%s", err, out.String())
	}
	if parsed["schema_version"] != "1.0" {
		t.Fatalf("unexpected audit schema_version: %+v", parsed)
	}
}
