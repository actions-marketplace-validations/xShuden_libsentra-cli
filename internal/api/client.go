// Package api provides a pure-stdlib HTTPS client for the public LibSentra HTTP API.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultBaseURL is the production LibSentra API origin.
	DefaultBaseURL = "https://libsentra.com"

	// MaxManifestBytes matches the server's 4 MiB manifest upload limit.
	MaxManifestBytes int64 = 4 << 20

	// MaxArchiveBytes matches the server's 100 MiB private archive upload limit.
	MaxArchiveBytes int64 = 100 << 20

	maxResponseBytes int64 = 16 << 20
	maxRetries             = 2
)

// RateLimit holds quota metadata parsed from X-RateLimit-* response headers.
type RateLimit struct {
	Limit     int   `json:"limit,omitempty"`
	Remaining int   `json:"remaining,omitempty"`
	ResetUnix int64 `json:"reset_unix,omitempty"`
	Present   bool  `json:"present,omitempty"`
}

// APIError represents an HTTP error returned by the LibSentra API.
type APIError struct {
	StatusCode int
	Message    string
	RateLimit  RateLimit
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("HTTP %d: %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("HTTP %d", e.StatusCode)
}

// IsAuthOrQuota reports whether the error reflects authentication, plan permission,
// or daily quota rejection (HTTP 401, 403, or 429).
func (e *APIError) IsAuthOrQuota() bool {
	return e.StatusCode == http.StatusUnauthorized ||
		e.StatusCode == http.StatusForbidden ||
		e.StatusCode == http.StatusTooManyRequests
}

// Client is a concurrency-safe HTTPS client for the LibSentra API.
type Client struct {
	baseURL      string
	apiKey       string
	userAgent    string
	allowPrivate bool
	customHTTP   bool
	httpClient   *http.Client
	backoff      func(attempt int) time.Duration
}

// Option configures a Client.
type Option func(*Client)

// WithHTTPClient injects a custom *http.Client (primarily for tests).
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
			c.customHTTP = true
		}
	}
}

// WithAllowPrivateAPI permits private/internal HTTPS endpoints (e.g. self-hosted deployments).
func WithAllowPrivateAPI(allow bool) Option {
	return func(c *Client) {
		c.allowPrivate = allow
	}
}

// WithUserAgent overrides the User-Agent string.
func WithUserAgent(ua string) Option {
	return func(c *Client) {
		if strings.TrimSpace(ua) != "" {
			c.userAgent = strings.TrimSpace(ua)
		}
	}
}

// WithBackoff overrides retry sleep duration (primarily for tests).
func WithBackoff(fn func(attempt int) time.Duration) Option {
	return func(c *Client) {
		if fn != nil {
			c.backoff = fn
		}
	}
}

// ValidateBaseURL verifies that baseURL uses HTTPS to a public host (or HTTP/HTTPS on loopback for local dev).
func ValidateBaseURL(raw string) (string, error) {
	return validateBaseURL(raw, false)
}

func validateBaseURL(raw string, allowPrivate bool) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return DefaultBaseURL, nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("invalid API URL %q", raw)
	}
	if u.User != nil {
		return "", errors.New("API URL must not contain embedded credentials")
	}
	scheme := strings.ToLower(u.Scheme)
	host := u.Hostname()
	switch scheme {
	case "https":
		if !allowPrivate {
			if isRestrictedHostname(host) {
				return "", fmt.Errorf("API URL must use a public host, got %q (pass --allow-private-api for internal hosts)", host)
			}
			if ip := net.ParseIP(host); ip != nil && isPrivateOrRestrictedIP(ip) {
				return "", fmt.Errorf("API URL must use a public IP address, got %q (pass --allow-private-api for internal hosts)", host)
			}
		}
		return trimmed, nil
	case "http":
		if isLoopbackHost(host) {
			return trimmed, nil
		}
		return "", fmt.Errorf("insecure http:// API URL is only allowed for localhost/127.0.0.1, got %q", u.Host)
	default:
		return "", fmt.Errorf("unsupported API URL scheme %q (expected https)", u.Scheme)
	}
}

// ValidateWebhookURL validates that a watchlist webhook URL is HTTPS and not targeting internal networks.
func ValidateWebhookURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("invalid webhook URL %q", raw)
	}
	if u.User != nil {
		return "", errors.New("webhook URL must not contain embedded credentials")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", errors.New("webhook URL must use https://")
	}
	host := u.Hostname()
	if isRestrictedHostname(host) {
		return "", fmt.Errorf("webhook URL must target a public host, got %q", host)
	}
	if ip := net.ParseIP(host); ip != nil && isPrivateOrRestrictedIP(ip) {
		return "", fmt.Errorf("webhook URL must not target private or link-local IP %q", host)
	}
	return trimmed, nil
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func isRestrictedHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == "localhost" ||
		strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".local") ||
		strings.HasSuffix(h, ".internal")
}

func isPrivateOrRestrictedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
		// Block RFC 6598 CGNAT (100.64.0.0/10), including cloud metadata overlays like 100.100.100.200.
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return true
		}
	}
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified()
}

// NewClient constructs a validated LibSentra API client.
func NewClient(baseURL, apiKey, version string, opts ...Option) (*Client, error) {
	v := strings.TrimSpace(version)
	if v == "" {
		v = "dev"
	}
	c := &Client{
		apiKey:    strings.TrimSpace(apiKey),
		userAgent: fmt.Sprintf("libsentra-cli/%s (%s/%s)", v, runtime.GOOS, runtime.GOARCH),
		backoff: func(attempt int) time.Duration {
			switch attempt {
			case 0:
				return 250 * time.Millisecond
			default:
				return 750 * time.Millisecond
			}
		},
	}
	for _, opt := range opts {
		opt(c)
	}

	cleanURL, err := validateBaseURL(baseURL, c.allowPrivate)
	if err != nil {
		return nil, err
	}
	c.baseURL = cleanURL

	if !c.customHTTP {
		parsedBase, _ := url.Parse(cleanURL)
		dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
		tr := &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          10,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if c.allowPrivate || (parsedBase != nil && isLoopbackHost(parsedBase.Hostname())) {
					return dialer.DialContext(ctx, network, addr)
				}
				host, port, splitErr := net.SplitHostPort(addr)
				if splitErr != nil {
					return nil, splitErr
				}
				ips, lookupErr := net.DefaultResolver.LookupIPAddr(ctx, host)
				if lookupErr != nil || len(ips) == 0 {
					return nil, fmt.Errorf("resolve %q: %w", host, lookupErr)
				}
				for _, resolved := range ips {
					if isPrivateOrRestrictedIP(resolved.IP) {
						return nil, fmt.Errorf("refusing connection to non-public IP %s resolved for %q", resolved.IP.String(), host)
					}
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
			},
		}
		c.httpClient = &http.Client{
			Timeout:   190 * time.Second,
			Transport: tr,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return errors.New("stopped after too many redirects")
				}
				if _, err := validateBaseURL(req.URL.String(), c.allowPrivate); err != nil {
					return err
				}
				if parsedBase != nil && !strings.EqualFold(req.URL.Host, parsedBase.Host) {
					return errors.New("refusing cross-origin API redirect")
				}
				return nil
			},
		}
	}
	return c, nil
}

// Response carries raw JSON alongside parsed headers for a successful API call.
type Response struct {
	StatusCode int
	Body       json.RawMessage
	RateLimit  RateLimit
}

// AccountProfile models GET /api/v1/auth/me.
type AccountProfile struct {
	AccountID        string     `json:"account_id"`
	Email            string     `json:"email"`
	Plan             string     `json:"plan"`
	DailyQuota       int        `json:"daily_quota"`
	DailyAnalysisCap int        `json:"daily_analysis_cap,omitempty"`
	EmailVerified    bool       `json:"email_verified"`
	CreatedAt        *time.Time `json:"created_at,omitempty"`
}

// ReportFinding models an individual sanitized finding in a package report.
type ReportFinding struct {
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Source      *struct {
		Engine string `json:"engine,omitempty"`
		RuleID string `json:"rule_id,omitempty"`
	} `json:"source,omitempty"`
	Scope *struct {
		VirtualPath string `json:"virtual_path,omitempty"`
		Line        int    `json:"line,omitempty"`
	} `json:"scope,omitempty"`
}

// PackageScorecard models the unified Malware + CVE + License + Health scorecard.
type PackageScorecard struct {
	OverallScore    int      `json:"overall_score"`
	Grade           string   `json:"grade"`
	MalwareScore    int      `json:"malware_score"`
	VulnScore       int      `json:"vuln_score"`
	LicenseScore    int      `json:"license_score"`
	HealthScore     int      `json:"health_score"`
	DetectedLicense string   `json:"detected_license,omitempty"`
	LicenseCategory string   `json:"license_category"`
	CVECount        int      `json:"cve_count"`
	RiskFactors     []string `json:"risk_factors,omitempty"`
}

// PackageReport models a package analysis report payload.
type PackageReport struct {
	ReportID       string            `json:"report_id,omitempty"`
	GeneratedAt    *time.Time        `json:"generated_at,omitempty"`
	PURL           string            `json:"purl,omitempty"`
	Ecosystem      string            `json:"ecosystem,omitempty"`
	Verdict        string            `json:"verdict"`
	Coverage       string            `json:"coverage,omitempty"`
	ConfidenceBand string            `json:"confidence_band,omitempty"`
	PolicyDecision string            `json:"policy_decision,omitempty"`
	ArchiveSHA256  string            `json:"archive_sha256,omitempty"`
	Evidence       []ReportFinding   `json:"evidence,omitempty"`
	Scorecard      *PackageScorecard `json:"scorecard,omitempty"`
}

// CampaignIndicator identifies one normalized pivot shared across related packages.
type CampaignIndicator struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// RelatedCampaignPackage describes one correlated malicious or suspicious release.
type RelatedCampaignPackage struct {
	PURL             string              `json:"purl"`
	Ecosystem        string              `json:"ecosystem"`
	Verdict          string              `json:"verdict"`
	GeneratedAt      time.Time           `json:"generated_at"`
	SharedIndicators []CampaignIndicator `json:"shared_indicators,omitempty"`
	MatchScore       int                 `json:"match_score,omitempty"`
}

// CampaignCluster groups packages sharing high-signal threat indicators.
type CampaignCluster struct {
	ClusterID         string                   `json:"cluster_id"`
	IndicatorCount    int                      `json:"indicator_count"`
	Indicators        []CampaignIndicator      `json:"indicators,omitempty"`
	RelatedPackages   []RelatedCampaignPackage `json:"related_packages,omitempty"`
	TotalRelatedCount int                      `json:"total_related_count"`
}

// LookupResult models GET /api/v1/lookup and POST /api/v1/scans.
type LookupResult struct {
	Status           string           `json:"status"`
	PURL             string           `json:"purl"`
	QueuedForBacklog bool             `json:"queued_for_backlog,omitempty"`
	PublishedAt      *time.Time       `json:"published_at,omitempty"`
	Report           *PackageReport   `json:"report,omitempty"`
	Campaign         *CampaignCluster `json:"campaign,omitempty"`
}

// DependencyFinding models a finding summary within a batch manifest report.
type DependencyFinding struct {
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Location    string `json:"location,omitempty"`
}

// DependencyResult models one dependency row returned by POST /api/v1/batch/manifest.
type DependencyResult struct {
	PURL                 string              `json:"purl"`
	Ecosystem            string              `json:"ecosystem"`
	Status               string              `json:"status"`
	QueuedForBacklog     bool                `json:"queued_for_backlog,omitempty"`
	ReportID             string              `json:"report_id,omitempty"`
	Verdict              string              `json:"verdict,omitempty"`
	Coverage             string              `json:"coverage,omitempty"`
	ConfidenceBand       string              `json:"confidence_band,omitempty"`
	PolicyDecision       string              `json:"policy_decision,omitempty"`
	ArchiveSHA256        string              `json:"archive_sha256,omitempty"`
	ExpectedSHA256       string              `json:"expected_sha256,omitempty"`
	HashStatus           string              `json:"hash_status,omitempty"`
	SupplyChainTags      []string            `json:"supply_chain_tags,omitempty"`
	OverallScore         int                 `json:"overall_score,omitempty"`
	RiskGrade            string              `json:"risk_grade,omitempty"`
	CampaignID           string              `json:"campaign_id,omitempty"`
	CampaignRelatedCount int                 `json:"campaign_related_count,omitempty"`
	EvidenceCount        int                 `json:"evidence_count"`
	Findings             []DependencyFinding `json:"findings,omitempty"`
}

// BatchSummary models the summary object returned by POST /api/v1/batch/manifest.
type BatchSummary struct {
	TotalDependencies int    `json:"total_dependencies"`
	Analyzed          int    `json:"analyzed"`
	NotAnalyzed       int    `json:"not_analyzed"`
	QueuedForBacklog  int    `json:"queued_for_backlog"`
	Clean             int    `json:"clean"`
	Suspicious        int    `json:"suspicious"`
	Malicious         int    `json:"malicious"`
	Inconclusive      int    `json:"inconclusive"`
	Error             int    `json:"error"`
	HashVerified      int    `json:"hash_verified,omitempty"`
	HashMismatches    int    `json:"hash_mismatches,omitempty"`
	WorkflowFindings  int    `json:"workflow_findings,omitempty"`
	HighestVerdict    string `json:"highest_verdict,omitempty"`
	OverallPolicy     string `json:"overall_policy"`
}

// WorkflowFinding models a security issue detected in a GitHub Actions workflow YAML file.
type WorkflowFinding struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Description string `json:"description"`
	File        string `json:"file,omitempty"`
	Line        int    `json:"line,omitempty"`
	Job         string `json:"job,omitempty"`
	Step        string `json:"step,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

// AIComponentSummary models an AI model or dataset entry extracted from an SBOM/AIBOM.
type AIComponentSummary struct {
	Name        string `json:"name"`
	Version     string `json:"version,omitempty"`
	Type        string `json:"type"`
	PURL        string `json:"purl,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	ModelFormat string `json:"model_format,omitempty"`
	RiskHint    string `json:"risk_hint,omitempty"`
}

// BatchScanResult models POST /api/v1/batch/manifest?format=json.
type BatchScanResult struct {
	SchemaVersion    string               `json:"schema_version"`
	GeneratedAt      time.Time            `json:"generated_at"`
	SnapshotID       string               `json:"snapshot_id,omitempty"`
	Filename         string               `json:"filename"`
	ManifestType     string               `json:"manifest_type"`
	SBOMFormat       string               `json:"sbom_format,omitempty"`
	Authenticated    bool                 `json:"authenticated"`
	SkippedLines     int                  `json:"skipped_lines,omitempty"`
	Truncated        bool                 `json:"truncated,omitempty"`
	Summary          BatchSummary         `json:"summary"`
	Dependencies     []DependencyResult   `json:"dependencies"`
	AIComponents     []AIComponentSummary `json:"ai_components,omitempty"`
	WorkflowFindings []WorkflowFinding    `json:"workflow_findings,omitempty"`
}

// DiffFinding models an added or removed finding in GET /api/v1/diff.
type DiffFinding struct {
	CheckLayer  string `json:"check_layer"`
	Kind        string `json:"kind"`
	Severity    string `json:"severity"`
	Location    string `json:"location,omitempty"`
	Description string `json:"description"`
}

// DiffPolicyViolation models a semantic version upgrade policy violation.
type DiffPolicyViolation struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Action   string `json:"action"`
	Message  string `json:"message"`
}

// DiffResult models GET /api/v1/diff.
type DiffResult struct {
	Status               string                `json:"status"`
	PackageKey           string                `json:"package_key"`
	FromPURL             string                `json:"from_purl"`
	ToPURL               string                `json:"to_purl"`
	FromAnalyzed         bool                  `json:"from_analyzed"`
	ToAnalyzed           bool                  `json:"to_analyzed"`
	FromQueued           bool                  `json:"from_queued,omitempty"`
	ToQueued             bool                  `json:"to_queued,omitempty"`
	FromVerdict          string                `json:"from_verdict,omitempty"`
	ToVerdict            string                `json:"to_verdict,omitempty"`
	FromPolicy           string                `json:"from_policy,omitempty"`
	ToPolicy             string                `json:"to_policy,omitempty"`
	FileCountDelta       int                   `json:"file_count_delta,omitempty"`
	ExpandedBytesDelta   int64                 `json:"expanded_bytes_delta,omitempty"`
	VerdictEscalated     bool                  `json:"verdict_escalated,omitempty"`
	RiskChanged          bool                  `json:"risk_changed,omitempty"`
	SemverJump           string                `json:"semver_jump,omitempty"`
	SemanticPolicyAction string                `json:"semantic_policy_action,omitempty"`
	PolicyViolations     []DiffPolicyViolation `json:"policy_violations,omitempty"`
	Summary              string                `json:"summary,omitempty"`
	AddedFindings        []DiffFinding         `json:"added_findings,omitempty"`
	RemovedFindings      []DiffFinding         `json:"removed_findings,omitempty"`
}

// Me calls GET /api/v1/auth/me.
func (c *Client) Me(ctx context.Context) (AccountProfile, Response, error) {
	resp, err := c.do(ctx, http.MethodGet, "/api/v1/auth/me", "", nil)
	if err != nil {
		return AccountProfile{}, Response{}, err
	}
	var prof AccountProfile
	if err := json.Unmarshal(resp.Body, &prof); err != nil {
		return AccountProfile{}, resp, fmt.Errorf("decode account profile: %w", err)
	}
	return prof, resp, nil
}

// Lookup calls GET /api/v1/lookup?purl=...
func (c *Client) Lookup(ctx context.Context, purl string) (LookupResult, Response, error) {
	return c.LookupWithFeature(ctx, purl, "")
}

// LookupWithFeature calls GET /api/v1/lookup?purl=... and tags X-LibSentra-Feature when feature is non-empty.
func (c *Client) LookupWithFeature(ctx context.Context, purl, feature string) (LookupResult, Response, error) {
	path := "/api/v1/lookup?purl=" + url.QueryEscape(strings.TrimSpace(purl))
	var headers map[string]string
	if f := strings.TrimSpace(feature); f != "" {
		headers = map[string]string{"X-LibSentra-Feature": f}
	}
	resp, err := c.doWithHeaders(ctx, http.MethodGet, path, "", headers, nil)
	if err != nil {
		return LookupResult{}, Response{}, err
	}
	var out LookupResult
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return LookupResult{}, resp, fmt.Errorf("decode lookup response: %w", err)
	}
	return out, resp, nil
}

// LookupSTIX calls GET /api/v1/lookup?purl=...&format=stix for an analyzed report.
func (c *Client) LookupSTIX(ctx context.Context, purl string) (Response, error) {
	path := "/api/v1/lookup?purl=" + url.QueryEscape(strings.TrimSpace(purl)) + "&format=stix"
	return c.do(ctx, http.MethodGet, path, "", nil)
}

// Scan calls POST /api/v1/scans for a single PURL.
func (c *Client) Scan(ctx context.Context, purl string) (PackageReport, Response, error) {
	payload, err := json.Marshal(map[string]string{"purl": strings.TrimSpace(purl)})
	if err != nil {
		return PackageReport{}, Response{}, err
	}
	resp, err := c.do(ctx, http.MethodPost, "/api/v1/scans", "application/json", bytes.NewReader(payload))
	if err != nil {
		return PackageReport{}, Response{}, err
	}
	// /api/v1/scans may return either a direct report object or a lookup-style wrapper.
	var wrapper struct {
		Status string         `json:"status"`
		Report *PackageReport `json:"report"`
	}
	if err := json.Unmarshal(resp.Body, &wrapper); err == nil && wrapper.Report != nil {
		return *wrapper.Report, resp, nil
	}
	var rep PackageReport
	if err := json.Unmarshal(resp.Body, &rep); err != nil {
		return PackageReport{}, resp, fmt.Errorf("decode scan response: %w", err)
	}
	return rep, resp, nil
}

// ScanManifest calls POST /api/v1/batch/manifest?filename=...&format=json|sarif|cyclonedx|stix|spdx|openvex.
func (c *Client) ScanManifest(ctx context.Context, filename string, format string, body []byte) (Response, error) {
	return c.ScanManifestWithOptions(ctx, filename, format, "", "", body)
}

// ScanManifestWithOptions calls POST /api/v1/batch/manifest with optional snapshot tracking and project metadata.
func (c *Client) ScanManifestWithOptions(ctx context.Context, filename, format, track, project string, body []byte) (Response, error) {
	if int64(len(body)) > MaxManifestBytes {
		return Response{}, fmt.Errorf("manifest %q exceeds %d MiB limit", filename, MaxManifestBytes>>20)
	}
	fmtParam := strings.ToLower(strings.TrimSpace(format))
	switch fmtParam {
	case "sarif":
		fmtParam = "sarif"
	case "cyclonedx", "cdx", "cyclonedx-json":
		fmtParam = "cyclonedx"
	case "stix", "stix2", "stix-json":
		fmtParam = "stix"
	case "spdx", "spdx3", "spdx-json":
		fmtParam = "spdx"
	case "openvex", "vex", "openvex-json":
		fmtParam = "openvex"
	default:
		fmtParam = "json"
	}
	reqPath := fmt.Sprintf("/api/v1/batch/manifest?filename=%s&format=%s",
		url.QueryEscape(filename), url.QueryEscape(fmtParam),
	)
	if strings.TrimSpace(track) != "" {
		reqPath += "&track=" + url.QueryEscape(strings.TrimSpace(track))
	}
	if strings.TrimSpace(project) != "" {
		reqPath += "&project=" + url.QueryEscape(strings.TrimSpace(project))
	}
	return c.do(ctx, http.MethodPost, reqPath, "application/octet-stream", bytes.NewReader(body))
}

// Diff calls GET /api/v1/diff?from=...&to=...
func (c *Client) Diff(ctx context.Context, fromPURL, toPURL string) (DiffResult, Response, error) {
	return c.DiffWithPolicy(ctx, fromPURL, toPURL, "")
}

// DiffWithPolicy calls GET /api/v1/diff?from=...&to=...&policy=<standard|strict>.
func (c *Client) DiffWithPolicy(ctx context.Context, fromPURL, toPURL, policyMode string) (DiffResult, Response, error) {
	reqPath := "/api/v1/diff?from=" + url.QueryEscape(strings.TrimSpace(fromPURL)) +
		"&to=" + url.QueryEscape(strings.TrimSpace(toPURL))
	if pm := strings.ToLower(strings.TrimSpace(policyMode)); pm != "" {
		reqPath += "&policy=" + url.QueryEscape(pm)
	}
	resp, err := c.do(ctx, http.MethodGet, reqPath, "", nil)
	if err != nil {
		return DiffResult{}, Response{}, err
	}
	var out DiffResult
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return DiffResult{}, resp, fmt.Errorf("decode diff response: %w", err)
	}
	return out, resp, nil
}

// UploadArchive calls POST /api/v1/uploads/analyze for a private package archive.
func (c *Client) UploadArchive(ctx context.Context, eco, name, version, filename string, r io.ReadSeeker) (PackageReport, Response, error) {
	path := fmt.Sprintf("/api/v1/uploads/analyze?ecosystem=%s&name=%s&version=%s&filename=%s",
		url.QueryEscape(eco), url.QueryEscape(name), url.QueryEscape(version), url.QueryEscape(filename),
	)
	resp, err := c.do(ctx, http.MethodPost, path, "application/octet-stream", r)
	if err != nil {
		return PackageReport{}, Response{}, err
	}
	var rep PackageReport
	if err := json.Unmarshal(resp.Body, &rep); err != nil {
		return PackageReport{}, resp, fmt.Errorf("decode upload report: %w", err)
	}
	return rep, resp, nil
}

// Logout calls POST /api/v1/auth/logout (best-effort session/logout cleanup).
func (c *Client) Logout(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodPost, "/api/v1/auth/logout", "", nil)
	return err
}

// WatchlistsList calls GET /api/v1/watchlists.
func (c *Client) WatchlistsList(ctx context.Context) (Response, error) {
	return c.do(ctx, http.MethodGet, "/api/v1/watchlists", "", nil)
}

// WatchlistAdd calls POST /api/v1/watchlists after validating webhookURL.
func (c *Client) WatchlistAdd(ctx context.Context, eco, pkgName, webhookURL string) (Response, error) {
	cleanWebhook, err := ValidateWebhookURL(webhookURL)
	if err != nil {
		return Response{}, err
	}
	payload, err := json.Marshal(map[string]string{
		"ecosystem":    strings.TrimSpace(eco),
		"package_name": strings.TrimSpace(pkgName),
		"webhook_url":  cleanWebhook,
	})
	if err != nil {
		return Response{}, err
	}
	return c.do(ctx, http.MethodPost, "/api/v1/watchlists", "application/json", bytes.NewReader(payload))
}

// WatchlistDelete calls DELETE /api/v1/watchlists?watchlist_id=...
func (c *Client) WatchlistDelete(ctx context.Context, id string) (Response, error) {
	path := "/api/v1/watchlists?watchlist_id=" + url.QueryEscape(strings.TrimSpace(id))
	return c.do(ctx, http.MethodDelete, path, "", nil)
}

// WatchlistAlerts calls GET /api/v1/watchlists/alerts.
func (c *Client) WatchlistAlerts(ctx context.Context) (Response, error) {
	return c.do(ctx, http.MethodGet, "/api/v1/watchlists/alerts", "", nil)
}

// SBOMSnapshots calls GET /api/v1/sbom/snapshots.
func (c *Client) SBOMSnapshots(ctx context.Context) (Response, error) {
	return c.do(ctx, http.MethodGet, "/api/v1/sbom/snapshots", "", nil)
}

// SBOMRetroactiveAlerts calls GET /api/v1/sbom/retroactive-alerts.
func (c *Client) SBOMRetroactiveAlerts(ctx context.Context) (Response, error) {
	return c.do(ctx, http.MethodGet, "/api/v1/sbom/retroactive-alerts", "", nil)
}

func (c *Client) do(ctx context.Context, method, path, contentType string, body io.ReadSeeker) (Response, error) {
	return c.doWithHeaders(ctx, method, path, contentType, nil, body)
}

func (c *Client) doWithHeaders(ctx context.Context, method, path, contentType string, extraHeaders map[string]string, body io.ReadSeeker) (Response, error) {
	target := c.baseURL + path

	for attempt := 0; attempt <= maxRetries; attempt++ {
		if body != nil {
			if _, err := body.Seek(0, io.SeekStart); err != nil {
				return Response{}, fmt.Errorf("rewind request body: %w", err)
			}
		}

		var bodyReader io.Reader
		if body != nil {
			bodyReader = body
		}
		req, err := http.NewRequestWithContext(ctx, method, target, bodyReader)
		if err != nil {
			return Response{}, fmt.Errorf("build request: %w", err)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", c.userAgent)
		if c.apiKey != "" {
			req.Header.Set("Authorization", "Bearer "+c.apiKey)
		}
		for k, v := range extraHeaders {
			if k != "" && v != "" {
				req.Header.Set(k, v)
			}
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			if attempt < maxRetries && isTransientTransportError(err) && ctx.Err() == nil {
				if sleepErr := sleepCtx(ctx, c.backoff(attempt)); sleepErr != nil {
					return Response{}, sleepErr
				}
				continue
			}
			return Response{}, fmt.Errorf("request failed: %w", err)
		}

		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			return Response{}, fmt.Errorf("read response: %w", readErr)
		}

		rl := parseRateLimit(resp.Header)
		if attempt < maxRetries && isRetryableStatus(resp.StatusCode) && ctx.Err() == nil {
			if sleepErr := sleepCtx(ctx, c.backoff(attempt)); sleepErr != nil {
				return Response{}, sleepErr
			}
			continue
		}

		if resp.StatusCode >= 400 {
			return Response{}, &APIError{
				StatusCode: resp.StatusCode,
				Message:    extractErrorMessage(raw),
				RateLimit:  rl,
			}
		}

		return Response{
			StatusCode: resp.StatusCode,
			Body:       json.RawMessage(raw),
			RateLimit:  rl,
		}, nil
	}

	return Response{}, errors.New("request failed after retries")
}

func isRetryableStatus(code int) bool {
	return code == http.StatusBadGateway ||
		code == http.StatusServiceUnavailable ||
		code == http.StatusGatewayTimeout
}

func isTransientTransportError(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var netErr net.Error
	return errors.As(err, &netErr)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func parseRateLimit(h http.Header) RateLimit {
	var rl RateLimit
	if v, err := strconv.Atoi(strings.TrimSpace(h.Get("X-RateLimit-Limit"))); err == nil {
		rl.Limit = v
		rl.Present = true
	}
	if v, err := strconv.Atoi(strings.TrimSpace(h.Get("X-RateLimit-Remaining"))); err == nil {
		rl.Remaining = v
		rl.Present = true
	}
	if v, err := strconv.ParseInt(strings.TrimSpace(h.Get("X-RateLimit-Reset")), 10, 64); err == nil {
		rl.ResetUnix = v
		rl.Present = true
	}
	return rl
}

func extractErrorMessage(raw []byte) string {
	var doc struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(raw, &doc); err == nil {
		for _, candidate := range []string{doc.Error, doc.Message} {
			cleaned := sanitizeSingleLine(candidate, 160)
			if cleaned != "" {
				return cleaned
			}
		}
	}
	return "unexpected server error"
}

func sanitizeSingleLine(s string, maxLen int) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
		if maxLen > 0 && b.Len() >= maxLen {
			break
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}
