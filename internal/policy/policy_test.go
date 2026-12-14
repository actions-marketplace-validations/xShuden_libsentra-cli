package policy

import (
	"testing"

	"github.com/xShuden/libsentra-cli/internal/api"
)

func TestCheckBatchWithIgnoreAndThresholds(t *testing.T) {
	batch := api.BatchScanResult{
		Summary: api.BatchSummary{Suspicious: 1, HighestVerdict: "SUSPICIOUS"},
		Dependencies: []api.DependencyResult{
			{PURL: "pkg:npm/safe@1.0.0", Verdict: "NO_MALWARE_DETECTED"},
			{PURL: "pkg:pypi/noisy@2.0.0", Verdict: "SUSPICIOUS"},
		},
	}

	if CheckBatch(batch, ThresholdMalicious, nil) {
		t.Fatal("malicious threshold must allow suspicious-only batch")
	}
	if !CheckBatch(batch, ThresholdSuspicious, nil) {
		t.Fatal("suspicious threshold must fail suspicious batch")
	}
	if CheckBatch(batch, ThresholdSuspicious, NewIgnoreSet([]string{"pkg:pypi/noisy@2.0.0"})) {
		t.Fatal("ignored PURL must allow batch")
	}
	if CheckBatch(batch, ThresholdNone, nil) {
		t.Fatal("none threshold must always pass")
	}
}

func TestCheckDiffAndSARIF(t *testing.T) {
	d := api.DiffResult{
		ToPURL:           "pkg:npm/foo@1.1.0",
		ToVerdict:        "SUSPICIOUS",
		VerdictEscalated: true,
	}
	if !CheckDiff(d, true, ThresholdMalicious, nil) {
		t.Fatal("expected CheckDiff to fail when failOnEscalation=true")
	}
	if CheckDiff(d, false, ThresholdMalicious, nil) {
		t.Fatal("expected CheckDiff to pass when failOnEscalation=false and verdict is SUSPICIOUS")
	}

	sarif := []byte(`{"runs":[{"results":[{"ruleId":"libsentra/malicious-package","level":"error","properties":{"purl":"pkg:npm/evil@1.0.0","verdict":"MALICIOUS"}}]}]}`)
	if !CheckSARIF(sarif, ThresholdMalicious, nil) {
		t.Fatal("expected CheckSARIF to fail on malicious SARIF result")
	}
	if CheckSARIF(sarif, ThresholdMalicious, NewIgnoreSet([]string{"pkg:npm/evil@1.0.0"})) {
		t.Fatal("expected ignored SARIF result to pass")
	}
}

func TestCheckCycloneDXAndHashMismatch(t *testing.T) {
	cdxExploitable := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"bom-ref":"pkg:npm/evil@1.0.0","purl":"pkg:npm/evil@1.0.0","properties":[{"name":"libsentra:verdict","value":"MALICIOUS"}]}],"vulnerabilities":[{"id":"LIBSENTRA-1","analysis":{"state":"exploitable"},"affects":[{"ref":"pkg:npm/evil@1.0.0"}]}]}`)
	if !CheckCycloneDX(cdxExploitable, ThresholdMalicious, nil) {
		t.Fatal("expected CheckCycloneDX to fail on exploitable/MALICIOUS")
	}
	if CheckCycloneDX(cdxExploitable, ThresholdMalicious, NewIgnoreSet([]string{"pkg:npm/evil@1.0.0"})) {
		t.Fatal("expected ignored PURL to pass CheckCycloneDX")
	}

	cdxMismatch := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"bom-ref":"pkg:pypi/requests@2.32.3","purl":"pkg:pypi/requests@2.32.3","properties":[{"name":"libsentra:verdict","value":"NO_MALWARE_DETECTED"},{"name":"libsentra:hash_status","value":"mismatch"}]}]}`)
	if CheckCycloneDX(cdxMismatch, ThresholdMalicious, nil) {
		t.Fatal("malicious threshold must not fail on hash mismatch alone")
	}
	if !CheckCycloneDX(cdxMismatch, ThresholdSuspicious, nil) {
		t.Fatal("suspicious threshold must fail on CycloneDX hash mismatch")
	}

	batchMismatch := api.BatchScanResult{
		Summary: api.BatchSummary{HashMismatches: 1},
		Dependencies: []api.DependencyResult{
			{PURL: "pkg:pypi/requests@2.32.3", Verdict: "NO_MALWARE_DETECTED", HashStatus: "mismatch"},
		},
	}
	if CheckBatch(batchMismatch, ThresholdMalicious, nil) {
		t.Fatal("malicious threshold should allow hash mismatch only")
	}
	if !CheckBatch(batchMismatch, ThresholdSuspicious, nil) {
		t.Fatal("suspicious threshold must fail batch on hash mismatch")
	}
}

func TestCheckSTIXWithIgnoreAndHashMismatch(t *testing.T) {
	malBundle := []byte(`{"type":"bundle","objects":[{"type":"software","x_libsentra_purl":"pkg:npm/evil@1.0.0","x_libsentra_verdict":"MALICIOUS"},{"type":"malware","labels":["libsentra:verdict:malicious"]}]}`)
	if !CheckSTIX(malBundle, ThresholdMalicious, nil) {
		t.Fatal("expected CheckSTIX to fail on malicious software/malware bundle")
	}
	if CheckSTIX(malBundle, ThresholdMalicious, NewIgnoreSet([]string{"pkg:npm/evil@1.0.0"})) {
		t.Fatal("expected ignored PURL to pass CheckSTIX")
	}

	mismatchBundle := []byte(`{"type":"bundle","objects":[{"type":"software","x_libsentra_purl":"pkg:pypi/requests@2.32.3","x_libsentra_verdict":"NO_MALWARE_DETECTED"},{"type":"malware","labels":["integrity:sha256-mismatch"]}]}`)
	if CheckSTIX(mismatchBundle, ThresholdMalicious, nil) {
		t.Fatal("malicious threshold should not fail on hash mismatch only")
	}
	if !CheckSTIX(mismatchBundle, ThresholdSuspicious, nil) {
		t.Fatal("suspicious threshold must fail on STIX hash mismatch")
	}

	cleanBundle := []byte(`{"type":"bundle","objects":[{"type":"software","x_libsentra_purl":"pkg:npm/lodash@4.17.21","x_libsentra_verdict":"NO_MALWARE_DETECTED"}]}`)
	if CheckSTIX(cleanBundle, ThresholdSuspicious, nil) {
		t.Fatal("clean STIX bundle must pass suspicious threshold")
	}
}

func TestCheckBatchWorkflowFindings(t *testing.T) {
	staticOnly := api.BatchScanResult{
		ManifestType: "github-workflow",
		Summary:      api.BatchSummary{WorkflowFindings: 1, HighestVerdict: "SUSPICIOUS", OverallPolicy: "REVIEW"},
		WorkflowFindings: []api.WorkflowFinding{
			{RuleID: "GHA-002", Severity: "high", Title: "Unpinned action tag"},
		},
	}
	if CheckBatch(staticOnly, ThresholdMalicious, nil) {
		t.Fatal("static GHA-002 finding must not fail malicious threshold")
	}
	if !CheckBatch(staticOnly, ThresholdSuspicious, nil) {
		t.Fatal("static GHA-002 finding must fail suspicious threshold")
	}

	compromised := api.BatchScanResult{
		ManifestType: "github-workflow",
		Summary:      api.BatchSummary{WorkflowFindings: 1, Malicious: 1, HighestVerdict: "MALICIOUS", OverallPolicy: "BLOCK"},
		WorkflowFindings: []api.WorkflowFinding{
			{RuleID: "GHA-006", Severity: "critical", Title: "Compromised action"},
		},
	}
	if !CheckBatch(compromised, ThresholdMalicious, nil) {
		t.Fatal("GHA-006 compromised action must fail malicious threshold")
	}
}
