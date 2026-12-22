// Package output formats LibSentra responses for terminals, JSON consumers, SARIF scanners, and GitHub Step Summaries.
package output

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/xShuden/libsentra-cli/internal/api"
)

// Format identifies a CLI output serialization format.
type Format string

const (
	FormatTable     Format = "table"
	FormatJSON      Format = "json"
	FormatSARIF     Format = "sarif"
	FormatCycloneDX Format = "cyclonedx"
	FormatSTIX      Format = "stix"
	FormatSPDX      Format = "spdx"
	FormatOpenVEX   Format = "openvex"
	FormatMarkdown  Format = "markdown"
)

// ParseFormat normalizes and validates --format.
func ParseFormat(raw string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "table":
		return FormatTable, nil
	case "json":
		return FormatJSON, nil
	case "sarif":
		return FormatSARIF, nil
	case "cyclonedx", "cdx", "cyclonedx-json":
		return FormatCycloneDX, nil
	case "stix", "stix2", "stix-json":
		return FormatSTIX, nil
	case "spdx", "spdx3", "spdx-json":
		return FormatSPDX, nil
	case "openvex", "vex", "openvex-json":
		return FormatOpenVEX, nil
	case "markdown", "md":
		return FormatMarkdown, nil
	default:
		return "", fmt.Errorf("invalid format %q (expected table, json, sarif, cyclonedx, stix, spdx, openvex, or markdown)", raw)
	}
}

// HumanVerdict converts API verdict values into readable labels.
func HumanVerdict(v string) string {
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case "NO_MALWARE_DETECTED":
		return "Clean"
	case "SUSPICIOUS":
		return "Suspicious"
	case "MALICIOUS":
		return "Malicious"
	case "INCONCLUSIVE":
		return "Inconclusive"
	case "ERROR":
		return "Error"
	case "":
		return "Pending"
	default:
		return v
	}
}

// WriteRawJSON writes valid JSON terminated with a newline.
func WriteRawJSON(w io.Writer, raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		trimmed = []byte("{}")
	}
	if _, err := w.Write(trimmed); err != nil {
		return err
	}
	_, err := w.Write([]byte("\n"))
	return err
}

// MergeSARIF validates and combines one or more raw SARIF 2.1.0 documents into one log.
func MergeSARIF(docs [][]byte) ([]byte, error) {
	type sarifContainer struct {
		Schema  string            `json:"$schema"`
		Version string            `json:"version"`
		Runs    []json.RawMessage `json:"runs"`
	}
	validateDoc := func(raw []byte) (sarifContainer, error) {
		var doc sarifContainer
		if err := json.Unmarshal(raw, &doc); err != nil {
			return sarifContainer{}, fmt.Errorf("parse SARIF document: %w", err)
		}
		if !strings.HasPrefix(strings.TrimSpace(doc.Version), "2.1") || doc.Runs == nil {
			return sarifContainer{}, fmt.Errorf("invalid SARIF 2.1 document: missing version or runs")
		}
		return doc, nil
	}

	if len(docs) == 1 {
		if _, err := validateDoc(docs[0]); err != nil {
			return nil, err
		}
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, docs[0], "", "  "); err == nil {
			pretty.WriteByte('\n')
			return pretty.Bytes(), nil
		}
		return append(bytes.TrimSpace(docs[0]), '\n'), nil
	}

	merged := sarifContainer{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    make([]json.RawMessage, 0, len(docs)),
	}
	for _, raw := range docs {
		doc, err := validateDoc(raw)
		if err != nil {
			return nil, err
		}
		if doc.Schema != "" {
			merged.Schema = doc.Schema
		}
		if doc.Version != "" {
			merged.Version = doc.Version
		}
		merged.Runs = append(merged.Runs, doc.Runs...)
	}
	b, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// MergeCycloneDX combines multiple CycloneDX 1.6 JSON documents into one BOM,
// deduplicating components by bom-ref and vulnerabilities by id.
func MergeCycloneDX(docs [][]byte) ([]byte, error) {
	if len(docs) == 1 {
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, docs[0], "", "  "); err == nil {
			pretty.WriteByte('\n')
			return pretty.Bytes(), nil
		}
		return append(bytes.TrimSpace(docs[0]), '\n'), nil
	}

	type cdxContainer struct {
		Schema          string            `json:"$schema,omitempty"`
		BomFormat       string            `json:"bomFormat"`
		SpecVersion     string            `json:"specVersion"`
		SerialNumber    string            `json:"serialNumber,omitempty"`
		Version         int               `json:"version"`
		Metadata        json.RawMessage   `json:"metadata,omitempty"`
		Components      []json.RawMessage `json:"components"`
		Vulnerabilities []json.RawMessage `json:"vulnerabilities,omitempty"`
	}

	merged := cdxContainer{
		Schema:      "http://cyclonedx.org/schema/bom-1.6.schema.json",
		BomFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
		Components:  make([]json.RawMessage, 0),
	}
	seenComp := make(map[string]struct{})
	seenVuln := make(map[string]struct{})

	for idx, raw := range docs {
		var doc cdxContainer
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("parse CycloneDX document: %w", err)
		}
		if idx == 0 {
			if doc.Schema != "" {
				merged.Schema = doc.Schema
			}
			if doc.SpecVersion != "" {
				merged.SpecVersion = doc.SpecVersion
			}
			merged.SerialNumber = doc.SerialNumber
			merged.Metadata = doc.Metadata
		}
		for _, compRaw := range doc.Components {
			var idProbe struct {
				BOMRef string `json:"bom-ref"`
				PURL   string `json:"purl"`
			}
			_ = json.Unmarshal(compRaw, &idProbe)
			key := idProbe.BOMRef
			if key == "" {
				key = idProbe.PURL
			}
			if key != "" {
				if _, exists := seenComp[key]; exists {
					continue
				}
				seenComp[key] = struct{}{}
			}
			merged.Components = append(merged.Components, compRaw)
		}
		for _, vulnRaw := range doc.Vulnerabilities {
			var idProbe struct {
				ID string `json:"id"`
			}
			_ = json.Unmarshal(vulnRaw, &idProbe)
			if idProbe.ID != "" {
				if _, exists := seenVuln[idProbe.ID]; exists {
					continue
				}
				seenVuln[idProbe.ID] = struct{}{}
			}
			merged.Vulnerabilities = append(merged.Vulnerabilities, vulnRaw)
		}
	}

	b, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// MergeSTIX combines multiple STIX 2.1 bundle JSON payloads into a single bundle,
// keeping the first bundle ID and deduplicating objects by STIX id.
func MergeSTIX(docs [][]byte) ([]byte, error) {
	if len(docs) == 0 {
		return []byte(`{"type":"bundle","objects":[]}` + "\n"), nil
	}
	if len(docs) == 1 {
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, docs[0], "", "  "); err == nil {
			pretty.WriteByte('\n')
			return pretty.Bytes(), nil
		}
		return append(bytes.TrimSpace(docs[0]), '\n'), nil
	}

	type stixBundle struct {
		Type    string            `json:"type"`
		ID      string            `json:"id"`
		Objects []json.RawMessage `json:"objects"`
	}

	merged := stixBundle{
		Type:    "bundle",
		Objects: make([]json.RawMessage, 0),
	}
	seenIDs := make(map[string]struct{})
	for idx, raw := range docs {
		var doc stixBundle
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("parse STIX bundle: %w", err)
		}
		if idx == 0 && doc.ID != "" {
			merged.ID = doc.ID
		}
		for _, objRaw := range doc.Objects {
			var probe struct {
				ID string `json:"id"`
			}
			_ = json.Unmarshal(objRaw, &probe)
			if probe.ID != "" {
				if _, exists := seenIDs[probe.ID]; exists {
					continue
				}
				seenIDs[probe.ID] = struct{}{}
			}
			merged.Objects = append(merged.Objects, objRaw)
		}
	}

	b, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// MergeSPDX3 combines multiple SPDX 3.0.1 JSON-LD documents into one graph,
// deduplicating non-CreationInfo elements by spdxId.
func MergeSPDX3(docs [][]byte) ([]byte, error) {
	if len(docs) == 0 {
		return []byte(`{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[]}` + "\n"), nil
	}
	if len(docs) == 1 {
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, docs[0], "", "  "); err == nil {
			pretty.WriteByte('\n')
			return pretty.Bytes(), nil
		}
		return append(bytes.TrimSpace(docs[0]), '\n'), nil
	}

	type spdx3Doc struct {
		Context json.RawMessage   `json:"@context"`
		Graph   []json.RawMessage `json:"@graph"`
	}
	merged := spdx3Doc{
		Context: json.RawMessage(`"https://spdx.org/rdf/3.0.1/spdx-context.jsonld"`),
		Graph:   make([]json.RawMessage, 0),
	}
	seen := make(map[string]struct{})
	for idx, raw := range docs {
		var doc spdx3Doc
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("parse SPDX 3.0 document: %w", err)
		}
		if idx == 0 && len(doc.Context) > 0 {
			merged.Context = doc.Context
		}
		for _, nodeRaw := range doc.Graph {
			var probe struct {
				SPDXID string `json:"spdxId"`
				ID     string `json:"@id"`
			}
			_ = json.Unmarshal(nodeRaw, &probe)
			key := probe.SPDXID
			if key == "" {
				key = probe.ID
			}
			if key != "" {
				if _, ok := seen[key]; ok {
					continue
				}
				seen[key] = struct{}{}
			}
			merged.Graph = append(merged.Graph, nodeRaw)
		}
	}
	b, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// MergeOpenVEX combines multiple OpenVEX v0.2.0 documents into one advisory statement list.
func MergeOpenVEX(docs [][]byte) ([]byte, error) {
	if len(docs) == 0 {
		return []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","version":1,"statements":[]}` + "\n"), nil
	}
	if len(docs) == 1 {
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, docs[0], "", "  "); err == nil {
			pretty.WriteByte('\n')
			return pretty.Bytes(), nil
		}
		return append(bytes.TrimSpace(docs[0]), '\n'), nil
	}

	type vexDoc struct {
		Context    string            `json:"@context"`
		ID         string            `json:"@id,omitempty"`
		Author     string            `json:"author,omitempty"`
		Role       string            `json:"role,omitempty"`
		Timestamp  string            `json:"timestamp,omitempty"`
		Version    int               `json:"version"`
		Tooling    string            `json:"tooling,omitempty"`
		Statements []json.RawMessage `json:"statements"`
	}
	merged := vexDoc{
		Context:    "https://openvex.dev/ns/v0.2.0",
		Version:    1,
		Statements: make([]json.RawMessage, 0),
	}
	for idx, raw := range docs {
		var doc vexDoc
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("parse OpenVEX document: %w", err)
		}
		if idx == 0 {
			if doc.Context != "" {
				merged.Context = doc.Context
			}
			merged.ID = doc.ID
			merged.Author = doc.Author
			merged.Role = doc.Role
			merged.Timestamp = doc.Timestamp
			if doc.Version > 0 {
				merged.Version = doc.Version
			}
			merged.Tooling = doc.Tooling
		}
		merged.Statements = append(merged.Statements, doc.Statements...)
	}
	b, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// RenderAccountProfile renders /api/v1/auth/me output.
func RenderAccountProfile(w io.Writer, prof api.AccountProfile, format Format, raw []byte, rl api.RateLimit) error {
	if format == FormatJSON {
		return WriteRawJSON(w, raw)
	}
	capLabel := "-"
	if prof.DailyAnalysisCap > 0 {
		capLabel = fmt.Sprintf("%d", prof.DailyAnalysisCap)
	}
	if format == FormatMarkdown {
		_, err := fmt.Fprintf(w, "### LibSentra Account\n- **Email:** `%s`\n- **Plan:** `%s`\n- **Daily Quota:** `%d`\n- **Daily Analysis Cap:** `%s`\n- **Verified:** `%t`\n",
			escapeMD(prof.Email), escapeMD(prof.Plan), prof.DailyQuota, capLabel, prof.EmailVerified)
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintf(tw, "ACCOUNT\tPLAN\tDAILY QUOTA\tDAILY ANALYSIS CAP\tVERIFIED\n")
	fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%t\n", sanitizeTerminal(prof.Email), sanitizeTerminal(prof.Plan), prof.DailyQuota, capLabel, prof.EmailVerified)
	if err := tw.Flush(); err != nil {
		return err
	}
	writeRateLimitLine(w, rl)
	return nil
}

// RenderPackageReport renders a lookup or single scan report.
func RenderPackageReport(w io.Writer, status, purl string, queued bool, rep *api.PackageReport, format Format, raw []byte, rl api.RateLimit) error {
	return RenderPackageReportWithCampaign(w, status, purl, queued, rep, nil, format, raw, rl)
}

// RenderPackageReportWithCampaign renders a lookup or single scan report including optional campaign correlation.
func RenderPackageReportWithCampaign(w io.Writer, status, purl string, queued bool, rep *api.PackageReport, camp *api.CampaignCluster, format Format, raw []byte, rl api.RateLimit) error {
	if format == FormatJSON {
		return WriteRawJSON(w, raw)
	}

	verdictLabel := "Pending"
	policyLabel := "-"
	coverageLabel := "-"
	var findings []api.ReportFinding
	if rep != nil {
		verdictLabel = HumanVerdict(rep.Verdict)
		if rep.PolicyDecision != "" {
			policyLabel = rep.PolicyDecision
		}
		if rep.Coverage != "" {
			coverageLabel = rep.Coverage
		}
		findings = rep.Evidence
	} else if status == "not_analyzed" {
		if queued {
			verdictLabel = "Queued for Analysis"
		} else {
			verdictLabel = "Not Analyzed"
		}
	}

	if format == FormatMarkdown {
		fmt.Fprintf(w, "### LibSentra Package Report: `%s`\n", escapeMD(purl))
		fmt.Fprintf(w, "- **Verdict:** %s\n- **Policy:** %s\n- **Coverage:** %s\n- **Findings:** %d\n",
			escapeMD(verdictLabel), escapeMD(policyLabel), escapeMD(coverageLabel), len(findings))
		if rep != nil && rep.Scorecard != nil {
			sc := rep.Scorecard
			fmt.Fprintf(w, "- **Scorecard:** %d/100 (Grade `%s`) | Malware=%d, Vuln=%d, License=%d (%s), Health=%d\n",
				sc.OverallScore, escapeMD(sc.Grade), sc.MalwareScore, sc.VulnScore, sc.LicenseScore, escapeMD(sc.LicenseCategory), sc.HealthScore)
		}
		if camp != nil && camp.ClusterID != "" && camp.TotalRelatedCount > 0 {
			fmt.Fprintf(w, "- **Campaign Cluster:** `%s` (%d related packages) — https://libsentra.com/campaigns/%s\n",
				escapeMD(camp.ClusterID), camp.TotalRelatedCount, escapeMD(camp.ClusterID))
		}
		if len(findings) > 0 {
			fmt.Fprintln(w, "\n| Severity | Location | Description |")
			fmt.Fprintln(w, "|---|---|---|")
			for _, f := range findings {
				loc := "-"
				if f.Scope != nil && f.Scope.VirtualPath != "" {
					loc = f.Scope.VirtualPath
					if f.Scope.Line > 0 {
						loc = fmt.Sprintf("%s:%d", loc, f.Scope.Line)
					}
				}
				fmt.Fprintf(w, "| %s | `%s` | %s |\n", escapeMD(f.Severity), escapeMD(loc), escapeMD(f.Description))
			}
		}
		return nil
	}

	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintf(tw, "PACKAGE\tVERDICT\tPOLICY\tCOVERAGE\tFINDINGS\n")
	fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\n",
		sanitizeTerminal(purl), sanitizeTerminal(verdictLabel), sanitizeTerminal(policyLabel), sanitizeTerminal(coverageLabel), len(findings))
	if err := tw.Flush(); err != nil {
		return err
	}
	if rep != nil && rep.Scorecard != nil {
		sc := rep.Scorecard
		fmt.Fprintf(w, "Scorecard: %d/100 (Grade %s) | Malware=%d Vuln=%d License=%d Health=%d\n",
			sc.OverallScore, sanitizeTerminal(sc.Grade), sc.MalwareScore, sc.VulnScore, sc.LicenseScore, sc.HealthScore)
	}
	if camp != nil && camp.ClusterID != "" && camp.TotalRelatedCount > 0 {
		fmt.Fprintf(w, "Campaign: %s (%d related packages) -> https://libsentra.com/campaigns/%s\n",
			sanitizeTerminal(camp.ClusterID), camp.TotalRelatedCount, sanitizeTerminal(camp.ClusterID))
	}
	if len(findings) > 0 {
		fmt.Fprintln(w)
		ftw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintf(ftw, "SEVERITY\tLOCATION\tDESCRIPTION\n")
		for _, f := range findings {
			loc := "-"
			if f.Scope != nil && f.Scope.VirtualPath != "" {
				loc = f.Scope.VirtualPath
				if f.Scope.Line > 0 {
					loc = fmt.Sprintf("%s:%d", loc, f.Scope.Line)
				}
			}
			fmt.Fprintf(ftw, "%s\t%s\t%s\n", sanitizeTerminal(strings.ToUpper(f.Severity)), sanitizeTerminal(loc), sanitizeTerminal(f.Description))
		}
		if err := ftw.Flush(); err != nil {
			return err
		}
	}
	writeRateLimitLine(w, rl)
	return nil
}

// BatchReportItem pairs a discovered file path with its decoded scan response.
type BatchReportItem struct {
	Path   string              `json:"path"`
	Result api.BatchScanResult `json:"result"`
	Raw    json.RawMessage     `json:"-"`
}

// RenderBatchReports renders one or more batch manifest results in table, json, or markdown.
func RenderBatchReports(w io.Writer, items []BatchReportItem, format Format, rl api.RateLimit) error {
	if format == FormatJSON {
		if len(items) == 1 && len(items[0].Raw) > 0 {
			return WriteRawJSON(w, items[0].Raw)
		}
		bundle := struct {
			GeneratedAt time.Time        `json:"generated_at"`
			Summary     api.BatchSummary `json:"summary"`
			Manifests   []struct {
				Path   string              `json:"path"`
				Result api.BatchScanResult `json:"result"`
			} `json:"manifests"`
		}{
			GeneratedAt: time.Now().UTC(),
		}
		for _, item := range items {
			bundle.Summary.TotalDependencies += item.Result.Summary.TotalDependencies
			bundle.Summary.Analyzed += item.Result.Summary.Analyzed
			bundle.Summary.NotAnalyzed += item.Result.Summary.NotAnalyzed
			bundle.Summary.QueuedForBacklog += item.Result.Summary.QueuedForBacklog
			bundle.Summary.Clean += item.Result.Summary.Clean
			bundle.Summary.Suspicious += item.Result.Summary.Suspicious
			bundle.Summary.Malicious += item.Result.Summary.Malicious
			bundle.Summary.Inconclusive += item.Result.Summary.Inconclusive
			bundle.Summary.Error += item.Result.Summary.Error
			bundle.Summary.HashVerified += item.Result.Summary.HashVerified
			bundle.Summary.HashMismatches += item.Result.Summary.HashMismatches
			bundle.Summary.WorkflowFindings += item.Result.Summary.WorkflowFindings
			bundle.Manifests = append(bundle.Manifests, struct {
				Path   string              `json:"path"`
				Result api.BatchScanResult `json:"result"`
			}{Path: item.Path, Result: item.Result})
		}
		bundle.Summary.OverallPolicy = overallPolicyFromSummary(bundle.Summary)
		b, err := json.MarshalIndent(bundle, "", "  ")
		if err != nil {
			return err
		}
		return WriteRawJSON(w, b)
	}

	var totDeps, totClean, totSusp, totMal, totInc, totErr, totPending, totHashMis, totAIComp, totWorkflow int
	for _, item := range items {
		s := item.Result.Summary
		totDeps += s.TotalDependencies
		totClean += s.Clean
		totSusp += s.Suspicious
		totMal += s.Malicious
		totInc += s.Inconclusive
		totErr += s.Error
		totPending += s.NotAnalyzed
		totHashMis += s.HashMismatches
		totAIComp += len(item.Result.AIComponents)
		if s.WorkflowFindings > 0 {
			totWorkflow += s.WorkflowFindings
		} else {
			totWorkflow += len(item.Result.WorkflowFindings)
		}
	}

	if format == FormatMarkdown {
		fmt.Fprintln(w, "### LibSentra Supply-Chain Scan Summary")
		fmt.Fprintln(w)
		fmt.Fprintf(w, "- **Manifests scanned:** %d\n- **Dependencies:** %d (%d clean, %d suspicious, %d malicious, %d pending)\n",
			len(items), totDeps, totClean, totSusp, totMal, totPending)
		if totHashMis > 0 || totAIComp > 0 {
			fmt.Fprintf(w, "- **SBOM / AI Checks:** %d hash mismatches, %d AI components\n", totHashMis, totAIComp)
		}
		if totWorkflow > 0 {
			fmt.Fprintf(w, "- **GitHub Actions Workflows:** %d security findings\n", totWorkflow)
		}
		fmt.Fprintln(w)
		fmt.Fprintln(w, "| Manifest | Dependencies | Clean | Suspicious | Malicious | Pending | Policy |")
		fmt.Fprintln(w, "|---|---:|---:|---:|---:|---:|---|")
		for _, item := range items {
			s := item.Result.Summary
			fmt.Fprintf(w, "| `%s` | %d | %d | %d | %d | %d | %s |\n",
				escapeMD(item.Path), s.TotalDependencies, s.Clean, s.Suspicious, s.Malicious, s.NotAnalyzed, escapeMD(s.OverallPolicy))
		}
		var flaggedRows []string
		for _, item := range items {
			for _, dep := range item.Result.Dependencies {
				v := strings.ToUpper(strings.TrimSpace(dep.Verdict))
				isMismatch := strings.EqualFold(dep.HashStatus, "mismatch")
				if v == "MALICIOUS" || v == "SUSPICIOUS" || v == "ERROR" || v == "INCONCLUSIVE" || isMismatch {
					summary := "-"
					if len(dep.Findings) > 0 {
						summary = dep.Findings[0].Description
					}
					label := HumanVerdict(v)
					if isMismatch {
						label += " / Hash Mismatch"
					}
					if dep.CampaignID != "" && dep.CampaignRelatedCount > 0 {
						summary += fmt.Sprintf(" (Campaign %s: %d related)", dep.CampaignID, dep.CampaignRelatedCount)
					}
					flaggedRows = append(flaggedRows, fmt.Sprintf("| `%s` | `%s` | %s | %s | %s |",
						escapeMD(item.Path), escapeMD(dep.PURL), escapeMD(label), escapeMD(dep.PolicyDecision), escapeMD(summary)))
				}
			}
		}
		if len(flaggedRows) > 0 {
			fmt.Fprintln(w, "\n#### Flagged Dependencies")
			fmt.Fprintln(w, "| Manifest | Package | Verdict | Policy | Top Finding |")
			fmt.Fprintln(w, "|---|---|---|---|---|")
			for _, row := range flaggedRows {
				fmt.Fprintln(w, row)
			}
		}
		var wfRows []string
		for _, item := range items {
			for _, wf := range item.Result.WorkflowFindings {
				loc := fmt.Sprintf("%s:%d", wf.File, wf.Line)
				if wf.Line <= 0 {
					loc = wf.File
				}
				if loc == "" {
					loc = item.Path
				}
				wfRows = append(wfRows, fmt.Sprintf("| `%s` | `%s` | %s | `%s` | %s |",
					escapeMD(item.Path), escapeMD(wf.RuleID), escapeMD(strings.ToUpper(wf.Severity)), escapeMD(loc), escapeMD(wf.Title)))
			}
		}
		if len(wfRows) > 0 {
			fmt.Fprintln(w, "\n#### Workflow Security Findings")
			fmt.Fprintln(w, "| Workflow | Rule | Severity | Location | Issue |")
			fmt.Fprintln(w, "|---|---|---|---|---|")
			for _, row := range wfRows {
				fmt.Fprintln(w, row)
			}
		}
		return nil
	}

	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintf(tw, "MANIFEST\tDEPS\tCLEAN\tSUSPICIOUS\tMALICIOUS\tPENDING\tPOLICY\n")
	for _, item := range items {
		s := item.Result.Summary
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\t%s\n",
			sanitizeTerminal(item.Path), s.TotalDependencies, s.Clean, s.Suspicious, s.Malicious, s.NotAnalyzed, sanitizeTerminal(s.OverallPolicy))
	}
	if len(items) > 1 {
		fmt.Fprintf(tw, "TOTAL (%d)\t%d\t%d\t%d\t%d\t%d\t%s\n",
			len(items), totDeps, totClean, totSusp, totMal, totPending,
			overallPolicyFromCounts(totMal, totSusp, totInc, totErr, totHashMis, totWorkflow))
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	var anyFlagged bool
	for _, item := range items {
		for _, dep := range item.Result.Dependencies {
			v := strings.ToUpper(strings.TrimSpace(dep.Verdict))
			isMismatch := strings.EqualFold(dep.HashStatus, "mismatch")
			if v == "MALICIOUS" || v == "SUSPICIOUS" || v == "ERROR" || v == "INCONCLUSIVE" || isMismatch {
				if !anyFlagged {
					fmt.Fprintln(w)
					anyFlagged = true
				}
				top := "-"
				if len(dep.Findings) > 0 {
					top = dep.Findings[0].Description
				}
				badge := HumanVerdict(v)
				if isMismatch {
					badge = "Hash Mismatch"
				}
				if dep.CampaignID != "" && dep.CampaignRelatedCount > 0 {
					top += fmt.Sprintf(" [Campaign %s: %d related]", dep.CampaignID, dep.CampaignRelatedCount)
				}
				fmt.Fprintf(w, "  [%s] %s (%s): %s\n",
					sanitizeTerminal(badge), sanitizeTerminal(dep.PURL), sanitizeTerminal(item.Path), sanitizeTerminal(top))
			}
		}
	}
	for _, item := range items {
		for _, wf := range item.Result.WorkflowFindings {
			if !anyFlagged {
				fmt.Fprintln(w)
				anyFlagged = true
			}
			loc := item.Path
			if wf.Line > 0 {
				loc = fmt.Sprintf("%s:%d", item.Path, wf.Line)
			}
			fmt.Fprintf(w, "  [%s] %s (%s): %s\n",
				sanitizeTerminal(strings.ToUpper(wf.Severity)), sanitizeTerminal(wf.RuleID), sanitizeTerminal(loc), sanitizeTerminal(wf.Title))
		}
	}
	if totAIComp > 0 {
		fmt.Fprintf(w, "\nAI / ML components in SBOM: %d\n", totAIComp)
	}
	writeRateLimitLine(w, rl)
	return nil
}

// RenderDiff renders GET /api/v1/diff output.
func RenderDiff(w io.Writer, d api.DiffResult, format Format, raw []byte, rl api.RateLimit) error {
	if format == FormatJSON {
		return WriteRawJSON(w, raw)
	}
	if format == FormatMarkdown {
		fmt.Fprintf(w, "### LibSentra Version Diff\n- **From:** `%s` (%s)\n- **To:** `%s` (%s)\n- **Verdict Escalated:** `%t`\n- **Summary:** %s\n",
			escapeMD(d.FromPURL), escapeMD(HumanVerdict(d.FromVerdict)),
			escapeMD(d.ToPURL), escapeMD(HumanVerdict(d.ToVerdict)),
			d.VerdictEscalated, escapeMD(d.Summary))
		if d.SemverJump != "" || d.SemanticPolicyAction != "" {
			fmt.Fprintf(w, "- **Semver Jump:** `%s`\n- **Semantic Policy:** `%s`\n", escapeMD(d.SemverJump), escapeMD(d.SemanticPolicyAction))
		}
		if len(d.PolicyViolations) > 0 {
			fmt.Fprintln(w, "\n| Rule | Severity | Action | Violation |")
			fmt.Fprintln(w, "|---|---|---|---|")
			for _, v := range d.PolicyViolations {
				fmt.Fprintf(w, "| `%s` | %s | `%s` | %s |\n", escapeMD(v.RuleID), escapeMD(v.Severity), escapeMD(v.Action), escapeMD(v.Message))
			}
		}
		if len(d.AddedFindings) > 0 {
			fmt.Fprintln(w, "\n| Layer | Severity | Location | Added Finding |")
			fmt.Fprintln(w, "|---|---|---|---|")
			for _, f := range d.AddedFindings {
				fmt.Fprintf(w, "| %s | %s | `%s` | %s |\n", escapeMD(f.CheckLayer), escapeMD(f.Severity), escapeMD(f.Location), escapeMD(f.Description))
			}
		}
		return nil
	}

	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintf(tw, "FROM\tTO\tSTATUS\tESCALATED\tADDED\tREMOVED\n")
	fmt.Fprintf(tw, "%s (%s)\t%s (%s)\t%s\t%t\t%d\t%d\n",
		sanitizeTerminal(d.FromPURL), sanitizeTerminal(HumanVerdict(d.FromVerdict)),
		sanitizeTerminal(d.ToPURL), sanitizeTerminal(HumanVerdict(d.ToVerdict)),
		sanitizeTerminal(d.Status), d.VerdictEscalated, len(d.AddedFindings), len(d.RemovedFindings),
	)
	if err := tw.Flush(); err != nil {
		return err
	}
	if d.SemverJump != "" || d.SemanticPolicyAction != "" {
		fmt.Fprintf(w, "Semantic Policy: jump=%s action=%s\n", sanitizeTerminal(d.SemverJump), sanitizeTerminal(d.SemanticPolicyAction))
	}
	for _, v := range d.PolicyViolations {
		fmt.Fprintf(w, "  ! [%s] %s (%s): %s\n",
			sanitizeTerminal(strings.ToUpper(v.Action)), sanitizeTerminal(v.RuleID), sanitizeTerminal(v.Severity), sanitizeTerminal(v.Message))
	}
	if d.Summary != "" {
		fmt.Fprintf(w, "Summary: %s\n", sanitizeTerminal(d.Summary))
	}
	for _, f := range d.AddedFindings {
		loc := f.Location
		if loc == "" {
			loc = "-"
		}
		fmt.Fprintf(w, "  + [%s] %s (%s): %s\n",
			sanitizeTerminal(strings.ToUpper(f.Severity)), sanitizeTerminal(f.CheckLayer), sanitizeTerminal(loc), sanitizeTerminal(f.Description))
	}
	writeRateLimitLine(w, rl)
	return nil
}

func overallPolicyFromSummary(s api.BatchSummary) string {
	return overallPolicyFromCounts(s.Malicious, s.Suspicious, s.Inconclusive, s.Error, s.HashMismatches, s.WorkflowFindings)
}

func overallPolicyFromCounts(mal, susp, inc, errCnt, hashMis, wf int) string {
	switch {
	case mal > 0:
		return "BLOCK"
	case susp > 0 || inc > 0 || errCnt > 0 || hashMis > 0 || wf > 0:
		return "REVIEW"
	default:
		return "ALLOW"
	}
}

func writeRateLimitLine(w io.Writer, rl api.RateLimit) {
	if !rl.Present {
		return
	}
	fmt.Fprintf(w, "Quota: %d/%d remaining today\n", rl.Remaining, rl.Limit)
}

var ansiEscapeRe = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])|\x9b[0-?]*[ -/]*[@-~]`)

func stripANSIAndControls(s string) string {
	clean := ansiEscapeRe.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(clean))
	for _, r := range clean {
		if r == '\t' || r == '\n' {
			b.WriteRune(r)
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func sanitizeTerminal(s string) string {
	r := stripANSIAndControls(s)
	r = strings.ReplaceAll(r, "\r", " ")
	r = strings.ReplaceAll(r, "\n", " ")
	r = strings.ReplaceAll(r, "\t", "    ")
	return strings.TrimSpace(r)
}

var (
	reMDHTTPScheme = regexp.MustCompile(`(?i)\b(https?)://`)
	reMDWWW        = regexp.MustCompile(`(?i)\b(www)\.`)
)

func escapeMD(s string) string {
	r := stripANSIAndControls(s)
	r = strings.ReplaceAll(r, "\\", "\\\\")
	r = strings.ReplaceAll(r, "`", "\\`")
	r = strings.ReplaceAll(r, "|", "\\|")
	r = strings.ReplaceAll(r, "<", "&lt;")
	r = strings.ReplaceAll(r, ">", "&gt;")
	r = strings.ReplaceAll(r, "[", "\\[")
	r = strings.ReplaceAll(r, "]", "\\]")
	r = strings.ReplaceAll(r, "*", "\\*")
	r = strings.ReplaceAll(r, "_", "\\_")
	r = strings.ReplaceAll(r, "~", "\\~")
	r = strings.ReplaceAll(r, "#", "\\#")
	// Break autolink detection case-insensitively across GFM and linkify Markdown renderers.
	r = reMDHTTPScheme.ReplaceAllString(r, `${1}\://`)
	r = reMDWWW.ReplaceAllString(r, `${1}\.`)
	r = strings.ReplaceAll(r, "\t", "    ")
	r = strings.ReplaceAll(r, "\n", " ")
	return strings.TrimSpace(r)
}
