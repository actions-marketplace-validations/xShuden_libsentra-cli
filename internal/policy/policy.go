// Package policy evaluates scan, manifest, SARIF, and diff verdicts against CI/CD policy gates.
package policy

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/xShuden/libsentra-cli/internal/api"
)

// Threshold controls which verdicts trigger a non-zero policy exit code.
type Threshold string

const (
	ThresholdMalicious    Threshold = "malicious"
	ThresholdSuspicious   Threshold = "suspicious"
	ThresholdInconclusive Threshold = "inconclusive"
	ThresholdNone         Threshold = "none"
)

// ParseThreshold normalizes and validates a --fail-on value.
func ParseThreshold(raw string) (Threshold, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "malicious":
		return ThresholdMalicious, nil
	case "suspicious":
		return ThresholdSuspicious, nil
	case "inconclusive":
		return ThresholdInconclusive, nil
	case "none":
		return ThresholdNone, nil
	default:
		return "", fmt.Errorf("invalid fail-on threshold %q (expected malicious, suspicious, inconclusive, or none)", raw)
	}
}

// IgnoreSet stores canonical or raw PURLs excluded by project config.
type IgnoreSet map[string]struct{}

// NewIgnoreSet builds a case-normalized IgnoreSet.
func NewIgnoreSet(purls []string) IgnoreSet {
	out := make(IgnoreSet, len(purls))
	for _, p := range purls {
		if norm := normalizePURLKey(p); norm != "" {
			out[norm] = struct{}{}
		}
	}
	return out
}

func (s IgnoreSet) Contains(purl string) bool {
	if len(s) == 0 {
		return false
	}
	_, ok := s[normalizePURLKey(purl)]
	return ok
}

func normalizePURLKey(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

// CheckPackageReport reports whether a single package report violates threshold.
func CheckPackageReport(rep *api.PackageReport, threshold Threshold, ignore IgnoreSet) bool {
	if rep == nil || threshold == ThresholdNone || ignore.Contains(rep.PURL) {
		return false
	}
	return exceedsVerdict(rep.Verdict, threshold)
}

// CheckLookup reports whether a lookup response violates threshold.
func CheckLookup(res api.LookupResult, threshold Threshold, ignore IgnoreSet) bool {
	if threshold == ThresholdNone || ignore.Contains(res.PURL) {
		return false
	}
	if res.Report == nil {
		return threshold == ThresholdInconclusive
	}
	return exceedsVerdict(res.Report.Verdict, threshold)
}

// CheckBatch reports whether a batch manifest scan violates threshold after applying ignore.
func CheckBatch(res api.BatchScanResult, threshold Threshold, ignore IgnoreSet) bool {
	if threshold == ThresholdNone {
		return false
	}
	for _, wf := range res.WorkflowFindings {
		if workflowFindingViolates(wf, threshold) {
			return true
		}
	}
	if len(res.Dependencies) == 0 {
		if res.Summary.Malicious > 0 {
			return true
		}
		if threshold == ThresholdSuspicious && (res.Summary.Suspicious > 0 || res.Summary.HashMismatches > 0 || res.Summary.WorkflowFindings > 0) {
			return true
		}
		return exceedsVerdict(res.Summary.HighestVerdict, threshold)
	}
	for _, dep := range res.Dependencies {
		if ignore.Contains(dep.PURL) {
			continue
		}
		if exceedsVerdict(dep.Verdict, threshold) {
			return true
		}
		if threshold == ThresholdSuspicious && strings.EqualFold(dep.HashStatus, "mismatch") {
			return true
		}
	}
	return false
}

func workflowFindingViolates(wf api.WorkflowFinding, threshold Threshold) bool {
	ruleID := strings.ToUpper(strings.TrimSpace(wf.RuleID))
	if ruleID == "GHA-006" || ruleID == "CICD-006" {
		return threshold == ThresholdMalicious || threshold == ThresholdSuspicious
	}
	if threshold != ThresholdSuspicious {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(wf.Severity)) {
	case "critical", "high", "medium":
		return true
	default:
		return false
	}
}

// CheckDiff reports whether a version diff violates either escalation or threshold.
func CheckDiff(diff api.DiffResult, failOnEscalation bool, threshold Threshold, ignore IgnoreSet) bool {
	if ignore.Contains(diff.ToPURL) {
		return false
	}
	if failOnEscalation && diff.VerdictEscalated {
		return true
	}
	if threshold == ThresholdNone {
		return false
	}
	return exceedsVerdict(diff.ToVerdict, threshold)
}

// CheckSARIF evaluates a raw SARIF 2.1.0 payload against threshold.
func CheckSARIF(raw []byte, threshold Threshold, ignore IgnoreSet) bool {
	if threshold == ThresholdNone || len(raw) == 0 {
		return false
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID     string            `json:"ruleId"`
				Level      string            `json:"level"`
				Properties map[string]string `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false
	}

	var hasMalicious, hasSuspicious bool
	for _, run := range doc.Runs {
		for _, r := range run.Results {
			if p := r.Properties["purl"]; p != "" && ignore.Contains(p) {
				continue
			}
			pv := r.Properties["verdict"]
			if strings.EqualFold(pv, "MALICIOUS") || strings.EqualFold(r.Level, "error") || r.RuleID == "libsentra/malicious-package" {
				hasMalicious = true
			}
			if strings.EqualFold(pv, "SUSPICIOUS") || strings.EqualFold(r.Level, "warning") || r.RuleID == "libsentra/suspicious-package" {
				hasSuspicious = true
			}
		}
	}
	switch threshold {
	case ThresholdMalicious:
		return hasMalicious
	case ThresholdSuspicious:
		return hasMalicious || hasSuspicious
	default:
		return false
	}
}

// CheckCycloneDX evaluates a raw CycloneDX 1.6 JSON payload against threshold.
func CheckCycloneDX(raw []byte, threshold Threshold, ignore IgnoreSet) bool {
	if threshold == ThresholdNone {
		return false
	}
	if len(raw) == 0 {
		return true
	}
	var doc struct {
		Components []struct {
			BOMRef     string `json:"bom-ref"`
			PURL       string `json:"purl"`
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"components"`
		Vulnerabilities []struct {
			Analysis struct {
				State string `json:"state"`
			} `json:"analysis"`
			Affects []struct {
				Ref string `json:"ref"`
			} `json:"affects"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return true
	}

	var hasMalicious, hasSuspicious bool
	for _, comp := range doc.Components {
		key := comp.PURL
		if key == "" {
			key = comp.BOMRef
		}
		if key != "" && ignore.Contains(key) {
			continue
		}
		for _, prop := range comp.Properties {
			switch prop.Name {
			case "libsentra:verdict":
				if strings.EqualFold(prop.Value, "MALICIOUS") {
					hasMalicious = true
				} else if strings.EqualFold(prop.Value, "SUSPICIOUS") {
					hasSuspicious = true
				}
			case "libsentra:hash_status":
				if strings.EqualFold(prop.Value, "mismatch") {
					hasSuspicious = true
				}
			}
		}
	}
	for _, vuln := range doc.Vulnerabilities {
		allIgnored := len(vuln.Affects) > 0
		for _, a := range vuln.Affects {
			if a.Ref == "" || !ignore.Contains(a.Ref) {
				allIgnored = false
				break
			}
		}
		if allIgnored {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(vuln.Analysis.State)) {
		case "exploitable":
			hasMalicious = true
		case "in_triage":
			hasSuspicious = true
		}
	}

	switch threshold {
	case ThresholdMalicious:
		return hasMalicious
	case ThresholdSuspicious:
		return hasMalicious || hasSuspicious
	default:
		return false
	}
}

// CheckSTIX evaluates a raw STIX 2.1 bundle JSON payload against threshold.
func CheckSTIX(raw []byte, threshold Threshold, ignore IgnoreSet) bool {
	if threshold == ThresholdNone {
		return false
	}
	if len(raw) == 0 {
		return true
	}
	var bundle struct {
		Objects []struct {
			Type           string   `json:"type"`
			Name           string   `json:"name"`
			XLibSentraPURL string   `json:"x_libsentra_purl"`
			XLibSentraVerd string   `json:"x_libsentra_verdict"`
			Labels         []string `json:"labels"`
		} `json:"objects"`
	}
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return true
	}

	var (
		sawSoftware            bool
		unignoredSoftwareCount int
		softwareMalicious      bool
		softwareSuspicious     bool
		labelMalicious         bool
		labelSuspicious        bool
		labelHashMismatch      bool
	)
	for _, obj := range bundle.Objects {
		switch obj.Type {
		case "software":
			sawSoftware = true
			if obj.XLibSentraPURL != "" && ignore.Contains(obj.XLibSentraPURL) {
				continue
			}
			unignoredSoftwareCount++
			if strings.EqualFold(obj.XLibSentraVerd, "MALICIOUS") {
				softwareMalicious = true
			} else if strings.EqualFold(obj.XLibSentraVerd, "SUSPICIOUS") {
				softwareSuspicious = true
			}
		case "malware":
			for _, lbl := range obj.Labels {
				switch strings.ToLower(strings.TrimSpace(lbl)) {
				case "libsentra:verdict:malicious":
					labelMalicious = true
				case "libsentra:verdict:suspicious":
					labelSuspicious = true
				case "integrity:sha256-mismatch":
					labelHashMismatch = true
				}
			}
		}
	}
	if sawSoftware && unignoredSoftwareCount == 0 {
		return false
	}

	hasMalicious := softwareMalicious || (!sawSoftware && labelMalicious)
	hasSuspicious := softwareSuspicious || labelHashMismatch || (!sawSoftware && labelSuspicious)

	switch threshold {
	case ThresholdMalicious:
		return hasMalicious
	case ThresholdSuspicious:
		return hasMalicious || hasSuspicious
	default:
		return false
	}
}

// CheckSPDX3 evaluates a raw SPDX 3.0.1 JSON-LD payload against threshold.
func CheckSPDX3(raw []byte, threshold Threshold, ignore IgnoreSet) bool {
	if threshold == ThresholdNone {
		return false
	}
	if len(raw) == 0 {
		return true
	}
	var doc struct {
		Graph []struct {
			Type            string   `json:"type"`
			SPDXID          string   `json:"spdxId"`
			PackageURL      string   `json:"software_packageUrl"`
			AssessedElement string   `json:"assessedElement"`
			To              []string `json:"to"`
		} `json:"@graph"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return true
	}

	elemToPURL := make(map[string]string)
	for _, n := range doc.Graph {
		if n.SPDXID != "" && n.PackageURL != "" {
			elemToPURL[n.SPDXID] = n.PackageURL
		}
	}

	var hasMalicious, hasSuspicious bool
	for _, n := range doc.Graph {
		switch n.Type {
		case "security_VexAffectedVulnAssessmentRelationship", "security_VexUnderInvestigationVulnAssessmentRelationship":
			if p := elemToPURL[n.AssessedElement]; p != "" && ignore.Contains(p) {
				continue
			}
			allIgnored := len(n.To) > 0
			for _, ref := range n.To {
				if p := elemToPURL[ref]; p == "" || !ignore.Contains(p) {
					allIgnored = false
					break
				}
			}
			if allIgnored {
				continue
			}
			if n.Type == "security_VexAffectedVulnAssessmentRelationship" {
				hasMalicious = true
			} else {
				hasSuspicious = true
			}
		}
	}

	switch threshold {
	case ThresholdMalicious:
		return hasMalicious
	case ThresholdSuspicious:
		return hasMalicious || hasSuspicious
	default:
		return false
	}
}

// CheckOpenVEX evaluates a raw OpenVEX v0.2.0 JSON document against threshold.
func CheckOpenVEX(raw []byte, threshold Threshold, ignore IgnoreSet) bool {
	if threshold == ThresholdNone {
		return false
	}
	if len(raw) == 0 {
		return true
	}
	var doc struct {
		Statements []struct {
			Status   string `json:"status"`
			Products []struct {
				ID          string            `json:"@id"`
				Identifiers map[string]string `json:"identifiers"`
			} `json:"products"`
		} `json:"statements"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return true
	}

	var hasMalicious, hasSuspicious bool
	for _, st := range doc.Statements {
		allIgnored := len(st.Products) > 0
		for _, prod := range st.Products {
			key := prod.Identifiers["purl"]
			if key == "" {
				key = prod.ID
			}
			if key == "" || !ignore.Contains(key) {
				allIgnored = false
				break
			}
		}
		if allIgnored {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(st.Status)) {
		case "affected":
			hasMalicious = true
		case "under_investigation":
			hasSuspicious = true
		}
	}

	switch threshold {
	case ThresholdMalicious:
		return hasMalicious
	case ThresholdSuspicious:
		return hasMalicious || hasSuspicious
	default:
		return false
	}
}

func exceedsVerdict(v string, threshold Threshold) bool {
	norm := strings.ToUpper(strings.TrimSpace(v))
	switch threshold {
	case ThresholdMalicious:
		return norm == "MALICIOUS"
	case ThresholdSuspicious:
		return norm == "MALICIOUS" || norm == "SUSPICIOUS"
	case ThresholdInconclusive:
		return norm == "" || norm == "MALICIOUS" || norm == "SUSPICIOUS" || norm == "INCONCLUSIVE" || norm == "ERROR"
	default:
		return false
	}
}
