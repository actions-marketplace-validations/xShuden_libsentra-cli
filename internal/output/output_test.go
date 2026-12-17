package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/xShuden/libsentra-cli/internal/api"
)

func TestRenderBatchTableAndMarkdown(t *testing.T) {
	items := []BatchReportItem{
		{
			Path: "package-lock.json",
			Result: api.BatchScanResult{
				Summary: api.BatchSummary{
					TotalDependencies: 2,
					Analyzed:          2,
					Clean:             1,
					Malicious:         1,
					OverallPolicy:     "BLOCK",
				},
				Dependencies: []api.DependencyResult{
					{PURL: "pkg:npm/lodash@4.17.21", Verdict: "NO_MALWARE_DETECTED", PolicyDecision: "ALLOW"},
					{
						PURL:           "pkg:npm/evil-pkg@1.0.0",
						Verdict:        "MALICIOUS",
						PolicyDecision: "BLOCK",
						Findings:       []api.DependencyFinding{{Severity: "critical", Description: "Exfiltrates credentials on install"}},
					},
				},
			},
		},
	}

	var tb bytes.Buffer
	if err := RenderBatchReports(&tb, items, FormatTable, api.RateLimit{Limit: 50, Remaining: 48, Present: true}); err != nil {
		t.Fatalf("RenderBatchReports(table) failed: %v", err)
	}
	if !strings.Contains(tb.String(), "package-lock.json") || !strings.Contains(tb.String(), "[Malicious] pkg:npm/evil-pkg@1.0.0") {
		t.Fatalf("unexpected table output:\n%s", tb.String())
	}

	var md bytes.Buffer
	if err := RenderBatchReports(&md, items, FormatMarkdown, api.RateLimit{}); err != nil {
		t.Fatalf("RenderBatchReports(markdown) failed: %v", err)
	}
	if !strings.Contains(md.String(), "| `package-lock.json` | 2 | 1 | 0 | 1 | 0 | BLOCK |") {
		t.Fatalf("unexpected markdown output:\n%s", md.String())
	}
}

func TestMergeSARIF(t *testing.T) {
	a := []byte(`{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"LibSentra"}},"results":[{"ruleId":"libsentra/malicious-package"}]}]}`)
	b := []byte(`{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"LibSentra"}},"results":[]}]}`)
	merged, err := MergeSARIF([][]byte{a, b})
	if err != nil {
		t.Fatalf("MergeSARIF failed: %v", err)
	}
	var doc struct {
		Runs []json.RawMessage `json:"runs"`
	}
	if err := json.Unmarshal(merged, &doc); err != nil {
		t.Fatalf("invalid merged SARIF JSON: %v", err)
	}
	if len(doc.Runs) != 2 {
		t.Fatalf("merged runs = %d, want 2", len(doc.Runs))
	}
}

func TestTerminalAndMarkdownSanitization(t *testing.T) {
	items := []BatchReportItem{
		{
			Path: "package-lock.json",
			Result: api.BatchScanResult{
				Summary: api.BatchSummary{TotalDependencies: 1, Malicious: 1, OverallPolicy: "BLOCK"},
				Dependencies: []api.DependencyResult{
					{
						PURL:           "pkg:npm/evil\x1b[31mFAKE\x1b[0m@1.0.0",
						Verdict:        "MALICIOUS",
						PolicyDecision: "BLOCK",
						Findings: []api.DependencyFinding{
							{Severity: "high", Description: "bad\\|`pipe\tcol<script>alert(1)</script>"},
						},
					},
				},
			},
		},
	}

	var tb bytes.Buffer
	if err := RenderBatchReports(&tb, items, FormatTable, api.RateLimit{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(tb.String(), "\x1b") || strings.Contains(tb.String(), "\t") {
		t.Fatalf("table output must strip ANSI escapes and tabs:\n%q", tb.String())
	}

	var md bytes.Buffer
	if err := RenderBatchReports(&md, items, FormatMarkdown, api.RateLimit{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(md.String(), "<script>") || strings.Contains(md.String(), "\x1b") || !strings.Contains(md.String(), "\\\\") {
		t.Fatalf("markdown output must neutralize HTML/backslashes/ANSI:\n%s", md.String())
	}
}

func TestMergeCycloneDXAndHashMismatchRender(t *testing.T) {
	f, err := ParseFormat("cyclonedx")
	if err != nil || f != FormatCycloneDX {
		t.Fatalf("ParseFormat(cyclonedx) = (%q, %v)", f, err)
	}
	f2, err := ParseFormat("cdx")
	if err != nil || f2 != FormatCycloneDX {
		t.Fatalf("ParseFormat(cdx) = (%q, %v)", f2, err)
	}

	doc1 := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"bom-ref":"pkg:npm/lodash@4.17.21","purl":"pkg:npm/lodash@4.17.21","name":"lodash"}],"vulnerabilities":[{"id":"LIBSENTRA-1"}]}`)
	doc2 := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"bom-ref":"pkg:npm/lodash@4.17.21","purl":"pkg:npm/lodash@4.17.21","name":"lodash"},{"bom-ref":"pkg:pypi/requests@2.32.3","purl":"pkg:pypi/requests@2.32.3","name":"requests"}],"vulnerabilities":[{"id":"LIBSENTRA-1"},{"id":"LIBSENTRA-2"}]}`)
	merged, err := MergeCycloneDX([][]byte{doc1, doc2})
	if err != nil {
		t.Fatalf("MergeCycloneDX failed: %v", err)
	}
	var out struct {
		Components      []json.RawMessage `json:"components"`
		Vulnerabilities []json.RawMessage `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(merged, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Components) != 2 || len(out.Vulnerabilities) != 2 {
		t.Fatalf("unexpected merged counts: comps=%d vulns=%d", len(out.Components), len(out.Vulnerabilities))
	}

	items := []BatchReportItem{
		{
			Path: "bom.json",
			Result: api.BatchScanResult{
				Summary: api.BatchSummary{
					TotalDependencies: 1,
					Analyzed:          1,
					Clean:             1,
					HashMismatches:    1,
					OverallPolicy:     "REVIEW",
				},
				Dependencies: []api.DependencyResult{
					{
						PURL:           "pkg:pypi/requests@2.32.3",
						Verdict:        "NO_MALWARE_DETECTED",
						PolicyDecision: "ALLOW",
						HashStatus:     "mismatch",
						Findings:       []api.DependencyFinding{{Severity: "high", Description: "SBOM SHA-256 mismatch"}},
					},
				},
				AIComponents: []api.AIComponentSummary{{Name: "model.pt", Type: "machine-learning-model"}},
			},
		},
	}
	var tb bytes.Buffer
	if err := RenderBatchReports(&tb, items, FormatTable, api.RateLimit{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tb.String(), "[Hash Mismatch]") || !strings.Contains(tb.String(), "AI / ML components in SBOM: 1") {
		t.Fatalf("unexpected table output:\n%s", tb.String())
	}
}

func TestParseFormatAndMergeSTIX(t *testing.T) {
	for _, raw := range []string{"stix", "stix2", "stix-json"} {
		f, err := ParseFormat(raw)
		if err != nil || f != FormatSTIX {
			t.Fatalf("ParseFormat(%q) = (%q, %v)", raw, f, err)
		}
	}

	b1 := []byte(`{"type":"bundle","id":"bundle--1","objects":[{"type":"identity","id":"identity--1"},{"type":"software","id":"software--1","name":"lodash"}]}`)
	b2 := []byte(`{"type":"bundle","id":"bundle--2","objects":[{"type":"identity","id":"identity--1"},{"type":"malware","id":"malware--2","name":"evil"}]}`)
	merged, err := MergeSTIX([][]byte{b1, b2})
	if err != nil {
		t.Fatalf("MergeSTIX failed: %v", err)
	}
	var out struct {
		Type    string            `json:"type"`
		ID      string            `json:"id"`
		Objects []json.RawMessage `json:"objects"`
	}
	if err := json.Unmarshal(merged, &out); err != nil {
		t.Fatal(err)
	}
	if out.Type != "bundle" || out.ID != "bundle--1" || len(out.Objects) != 3 {
		t.Fatalf("unexpected merged STIX bundle: type=%q id=%q objs=%d", out.Type, out.ID, len(out.Objects))
	}
}

func TestRenderBatchWorkflowFindings(t *testing.T) {
	items := []BatchReportItem{
		{
			Path: ".github/workflows/ci.yml",
			Result: api.BatchScanResult{
				ManifestType: "github-workflow",
				Summary: api.BatchSummary{
					WorkflowFindings: 1,
					Malicious:        1,
					HighestVerdict:   "MALICIOUS",
					OverallPolicy:    "BLOCK",
				},
				WorkflowFindings: []api.WorkflowFinding{
					{
						RuleID:   "GHA-006",
						Severity: "critical",
						Title:    "Compromised GitHub Action tj-actions/changed-files",
						File:     ".github/workflows/ci.yml",
						Line:     12,
					},
				},
			},
		},
	}

	var tb bytes.Buffer
	if err := RenderBatchReports(&tb, items, FormatTable, api.RateLimit{}); err != nil {
		t.Fatalf("RenderBatchReports(table) failed: %v", err)
	}
	if !strings.Contains(tb.String(), "[CRITICAL] GHA-006 (.github/workflows/ci.yml:12)") {
		t.Fatalf("unexpected workflow table output:\n%s", tb.String())
	}

	var md bytes.Buffer
	if err := RenderBatchReports(&md, items, FormatMarkdown, api.RateLimit{}); err != nil {
		t.Fatalf("RenderBatchReports(markdown) failed: %v", err)
	}
	if !strings.Contains(md.String(), "#### Workflow Security Findings") || !strings.Contains(md.String(), "GHA-006") {
		t.Fatalf("unexpected workflow markdown output:\n%s", md.String())
	}
}

func TestMarkdownAutolinkEscapeAndSingleDocSARIFValidation(t *testing.T) {
	escaped := escapeMD("*bold* _italic_ https://phish.example hTTpS://mixed.example www.evil.example WWW.mixed.example")
	if strings.Contains(escaped, "https://") || strings.Contains(escaped, "hTTpS://") || strings.Contains(escaped, "www.evil") || strings.Contains(escaped, "WWW.mixed") {
		t.Fatalf("escapeMD must neutralize autolinks case-insensitively, got %q", escaped)
	}
	if !strings.Contains(escaped, `\*bold\*`) || !strings.Contains(escaped, `\_italic\_`) {
		t.Fatalf("escapeMD must escape emphasis markers, got %q", escaped)
	}

	if _, err := MergeSARIF([][]byte{[]byte(`{"hello":"not-sarif"}`)}); err == nil {
		t.Fatal("MergeSARIF must reject single-doc JSON without valid SARIF version and runs")
	}
	validSingle := []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"LibSentra"}},"results":[]}]}`)
	if _, err := MergeSARIF([][]byte{validSingle}); err != nil {
		t.Fatalf("MergeSARIF failed on valid single SARIF doc: %v", err)
	}

	spdxMerged, err := MergeSPDX3([][]byte{
		[]byte(`{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[{"type":"software_Package","spdxId":"pkg-1","software_packageUrl":"pkg:npm/a@1.0.0"}]}`),
		[]byte(`{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[{"type":"software_Package","spdxId":"pkg-2","software_packageUrl":"pkg:npm/b@1.0.0"}]}`),
	})
	if err != nil || !strings.Contains(string(spdxMerged), "pkg-1") || !strings.Contains(string(spdxMerged), "pkg-2") {
		t.Fatalf("MergeSPDX3 failed: err=%v out=%s", err, string(spdxMerged))
	}

	vexMerged, err := MergeOpenVEX([][]byte{
		[]byte(`{"@context":"https://openvex.dev/ns/v0.2.0","version":1,"statements":[{"status":"affected"}]}`),
		[]byte(`{"@context":"https://openvex.dev/ns/v0.2.0","version":1,"statements":[{"status":"not_affected"}]}`),
	})
	if err != nil || !strings.Contains(string(vexMerged), "affected") || !strings.Contains(string(vexMerged), "not_affected") {
		t.Fatalf("MergeOpenVEX failed: err=%v out=%s", err, string(vexMerged))
	}

	var repBuf bytes.Buffer
	rep := &api.PackageReport{
		PURL:    "pkg:npm/demo@1.0.0",
		Verdict: "NO_MALWARE_DETECTED",
		Scorecard: &api.PackageScorecard{
			OverallScore: 95, Grade: "A", MalwareScore: 100, VulnScore: 100, LicenseScore: 100, LicenseCategory: "permissive", HealthScore: 85,
		},
	}
	if err := RenderPackageReport(&repBuf, "analyzed", rep.PURL, false, rep, FormatTable, nil, api.RateLimit{}); err != nil {
		t.Fatalf("RenderPackageReport scorecard failed: %v", err)
	}
	if !strings.Contains(repBuf.String(), "95/100 (Grade A)") {
		t.Fatalf("expected scorecard line in output, got:\n%s", repBuf.String())
	}

	var diffBuf bytes.Buffer
	diffRes := api.DiffResult{
		Status:               "compared",
		FromPURL:             "pkg:npm/demo@1.0.0",
		ToPURL:               "pkg:npm/demo@1.0.1",
		FromVerdict:          "NO_MALWARE_DETECTED",
		ToVerdict:            "SUSPICIOUS",
		SemverJump:           "patch",
		SemanticPolicyAction: "BLOCK",
		PolicyViolations:     []api.DiffPolicyViolation{{RuleID: "DIFF-002", Severity: "high", Action: "BLOCK", Message: "New install hook on patch"}},
	}
	if err := RenderDiff(&diffBuf, diffRes, FormatTable, nil, api.RateLimit{}); err != nil {
		t.Fatalf("RenderDiff failed: %v", err)
	}
	if !strings.Contains(diffBuf.String(), "DIFF-002") || !strings.Contains(diffBuf.String(), "action=BLOCK") {
		t.Fatalf("expected semantic diff policy violation in output, got:\n%s", diffBuf.String())
	}
}
