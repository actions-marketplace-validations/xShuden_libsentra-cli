package output

import (
	"strings"
	"testing"

	"github.com/xShuden/libsentra-cli/internal/api"
)

func TestRenderPRCommentIncludesMarkerSummaryAndScorecard(t *testing.T) {
	items := []BatchReportItem{
		{
			Path: "package-lock.json",
			Result: api.BatchScanResult{
				Summary: api.BatchSummary{
					TotalDependencies: 1,
					Analyzed:          1,
					Malicious:         1,
					OverallPolicy:     "BLOCK",
				},
				Dependencies: []api.DependencyResult{
					{
						PURL:           "pkg:npm/evil-demo@1.0.0",
						Verdict:        "MALICIOUS",
						PolicyDecision: "BLOCK",
						OverallScore:   10,
						RiskGrade:      "F",
						Findings:       []api.DependencyFinding{{Severity: "critical", Description: "Credential exfil"}},
					},
				},
			},
		},
	}

	md := RenderPRComment(items)
	for _, want := range []string{PRCommentMarker, "LibSentra Supply-Chain Scan Summary", "pkg:npm/evil-demo@1.0.0", "10/100", "Risk Scorecard Highlights"} {
		if !strings.Contains(md, want) {
			t.Fatalf("missing %q in PR comment:\n%s", want, md)
		}
	}
}
