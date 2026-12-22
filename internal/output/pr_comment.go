package output

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/xShuden/libsentra-cli/internal/api"
)

// PRCommentMarker is embedded at the top of PR/MR comments for idempotent upsert updates.
const PRCommentMarker = "<!-- libsentra-pr-guard -->"

// RenderPRComment formats BatchReportItem results into an idempotent Markdown PR/MR comment,
// including unified Risk Scorecards and CI/CD pipeline findings when present.
func RenderPRComment(items []BatchReportItem) string {
	var body bytes.Buffer
	body.WriteString(PRCommentMarker + "\n")
	_ = RenderBatchReports(&body, items, FormatMarkdown, api.RateLimit{})

	var scorecardRows []string
	for _, item := range items {
		for _, dep := range item.Result.Dependencies {
			if dep.OverallScore > 0 || dep.RiskGrade != "" {
				v := strings.ToUpper(strings.TrimSpace(dep.Verdict))
				if v == "MALICIOUS" || v == "SUSPICIOUS" || dep.OverallScore < 80 {
					scorecardRows = append(scorecardRows, fmt.Sprintf("| `%s` | `%s` | **%d/100** | %s |",
						escapeMD(item.Path), escapeMD(dep.PURL), dep.OverallScore, escapeMD(dep.RiskGrade)))
				}
			}
		}
	}
	if len(scorecardRows) > 0 {
		body.WriteString("\n#### Risk Scorecard Highlights\n")
		body.WriteString("| Manifest | Package | Score | Grade |\n")
		body.WriteString("|---|---|---:|---|\n")
		for _, row := range scorecardRows {
			body.WriteString(row + "\n")
		}
	}
	var campaignRows []string
	seenCamp := make(map[string]bool)
	for _, item := range items {
		for _, dep := range item.Result.Dependencies {
			if dep.CampaignID != "" && dep.CampaignRelatedCount > 0 && !seenCamp[dep.CampaignID] {
				seenCamp[dep.CampaignID] = true
				campaignRows = append(campaignRows, fmt.Sprintf("- **%s**: `%s` shares threat indicators with **%d** related package(s) — https://libsentra.com/campaigns/%s",
					escapeMD(dep.CampaignID), escapeMD(dep.PURL), dep.CampaignRelatedCount, escapeMD(dep.CampaignID)))
			}
		}
	}
	if len(campaignRows) > 0 {
		body.WriteString("\n#### Active Campaign Correlation\n")
		for _, row := range campaignRows {
			body.WriteString(row + "\n")
		}
	}
	return body.String()
}
