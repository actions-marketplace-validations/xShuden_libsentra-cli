package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xShuden/libsentra-cli/internal/api"
)

type stubAPI struct {
	lookupFn   func(purl, feature string) (api.LookupResult, api.Response, error)
	scanFn     func(purl string) (api.PackageReport, api.Response, error)
	diffFn     func(fromPURL, toPURL string) (api.DiffResult, api.Response, error)
	manifestFn func(filename, format string, body []byte) (api.Response, error)
}

func (s *stubAPI) LookupWithFeature(_ context.Context, purl, feature string) (api.LookupResult, api.Response, error) {
	return s.lookupFn(purl, feature)
}
func (s *stubAPI) Scan(_ context.Context, purl string) (api.PackageReport, api.Response, error) {
	return s.scanFn(purl)
}
func (s *stubAPI) Diff(_ context.Context, fromPURL, toPURL string) (api.DiffResult, api.Response, error) {
	return s.diffFn(fromPURL, toPURL)
}
func (s *stubAPI) ScanManifest(_ context.Context, filename, format string, body []byte) (api.Response, error) {
	return s.manifestFn(filename, format, body)
}

func TestMCPServerInitializeListAndTools(t *testing.T) {
	work := t.TempDir()
	lockPath := filepath.Join(work, "package-lock.json")
	if err := os.WriteFile(lockPath, []byte(`{"name":"demo","lockfileVersion":3}`), 0o644); err != nil {
		t.Fatal(err)
	}

	var gotFeature string
	stub := &stubAPI{
		lookupFn: func(purl, feature string) (api.LookupResult, api.Response, error) {
			gotFeature = feature
			if strings.Contains(purl, "missing-pkg") {
				return api.LookupResult{}, api.Response{}, &api.APIError{StatusCode: http.StatusNotFound, Message: "not found"}
			}
			return api.LookupResult{
				Status: "analyzed",
				PURL:   purl,
				Report: &api.PackageReport{
					ReportID:       "rpt-mcp-1",
					Verdict:        "MALICIOUS",
					PolicyDecision: "BLOCK",
					ConfidenceBand: "HIGH",
					Evidence: []api.ReportFinding{{
						Severity:    "critical",
						Description: "runtime tool poisoning",
						Source: &struct {
							Engine string `json:"engine,omitempty"`
							RuleID string `json:"rule_id,omitempty"`
						}{Engine: "sandbox", RuleID: "LS-DYN-MCP-001"},
					}},
				},
			}, api.Response{StatusCode: 200}, nil
		},
		scanFn: func(purl string) (api.PackageReport, api.Response, error) {
			return api.PackageReport{ReportID: "rpt-new", Verdict: "NO_MALWARE_DETECTED", PolicyDecision: "ALLOW"}, api.Response{StatusCode: 200}, nil
		},
		diffFn: func(fromPURL, toPURL string) (api.DiffResult, api.Response, error) {
			return api.DiffResult{Status: "ok", FromPURL: fromPURL, ToPURL: toPURL, VerdictEscalated: true}, api.Response{StatusCode: 200}, nil
		},
		manifestFn: func(filename, format string, body []byte) (api.Response, error) {
			return api.Response{StatusCode: 200, Body: []byte(`{"filename":"package-lock.json","summary":{"total_dependencies":1,"overall_policy":"ALLOW"}}`)}, nil
		},
	}

	srv := &Server{Client: stub, BaseURL: "https://libsentra.com", Version: "0.2.0", WorkspaceRoot: work}

	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"check_mcp_server","arguments":{"ecosystem":"npm","name":"@evil/mcp-srv","version":"1.0.0"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"check_huggingface_model","arguments":{"repo_id":"missing-pkg/model","scan_if_missing":true}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"diff_versions","arguments":{"ecosystem":"npm","name":"pkg","from_version":"1.0.0","to_version":"1.0.1"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"scan_manifest_file","arguments":{"path":"package-lock.json"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"scan_manifest_file","arguments":{"path":"../outside.json"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(reqs), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	if gotFeature != "mcp" {
		t.Fatalf("expected X-LibSentra-Feature=mcp, got %q", gotFeature)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 7 {
		t.Fatalf("expected 7 JSON-RPC responses (notification skipped), got %d:\n%s", len(lines), out.String())
	}

	var r2, r3, r4, r7 map[string]any
	_ = json.Unmarshal([]byte(lines[1]), &r2)
	_ = json.Unmarshal([]byte(lines[2]), &r3)
	_ = json.Unmarshal([]byte(lines[3]), &r4)
	_ = json.Unmarshal([]byte(lines[6]), &r7)

	tools := r2["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 5 {
		t.Fatalf("expected 5 MCP tools, got %d", len(tools))
	}
	c3 := r3["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(c3, "LS-DYN-MCP-001") || !strings.Contains(c3, "pkg:npm/%40evil/mcp-srv@1.0.0") {
		t.Fatalf("unexpected check_mcp_server result: %s", c3)
	}
	c4 := r4["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(c4, "NO_MALWARE_DETECTED") {
		t.Fatalf("expected fallback scan verdict on missing HF model: %s", c4)
	}
	if errFlag, _ := r7["result"].(map[string]any)["isError"].(bool); !errFlag {
		t.Fatalf("expected path traversal ../outside.json to return tool error: %v", r7)
	}
}
