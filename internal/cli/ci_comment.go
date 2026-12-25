package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/xShuden/libsentra-cli/internal/api"
	"github.com/xShuden/libsentra-cli/internal/discover"
	"github.com/xShuden/libsentra-cli/internal/output"
	"github.com/xShuden/libsentra-cli/internal/policy"
)

func runCIComment(ctx context.Context, opts *runtimeOpts, args []string, factory clientFactory) error {
	fs := flag.NewFlagSet("ci-comment", flag.ContinueOnError)
	fs.SetOutput(opts.stderr)
	apiFlag, keyFlag, failFlag, fmtFlag, outFlag := attachCommonFlags(fs, opts)
	pathFlag := fs.String("path", ".", "Directory or manifest file to scan")
	dryRunFlag := fs.Bool("dry-run", false, "Print rendered PR/MR comment to stdout without posting to SCM API")
	ghRepoFlag := fs.String("github-repo", strings.TrimSpace(os.Getenv("GITHUB_REPOSITORY")), "GitHub owner/repo (defaults to $GITHUB_REPOSITORY)")
	prFlag := fs.Int("pr", 0, "GitHub Pull Request number")
	ghAPIFlag := fs.String("github-api", "https://api.github.com", "GitHub REST API base URL")
	glProjFlag := fs.String("gitlab-project", strings.TrimSpace(os.Getenv("CI_PROJECT_ID")), "GitLab project ID or URL-encoded path (defaults to $CI_PROJECT_ID)")
	mrFlag := fs.Int("mr", envInt("CI_MERGE_REQUEST_IID"), "GitLab Merge Request IID (defaults to $CI_MERGE_REQUEST_IID)")
	glAPIFlag := fs.String("gitlab-api", "https://gitlab.com/api/v4", "GitLab REST API base URL")

	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if err := applyCommonFlags(opts, apiFlag, keyFlag, failFlag, fmtFlag, outFlag, factory); err != nil {
		return err
	}
	if err := requireKey(opts); err != nil {
		return err
	}

	target := strings.TrimSpace(*pathFlag)
	if fs.NArg() == 1 {
		target = strings.TrimSpace(fs.Arg(0))
	} else if fs.NArg() > 1 {
		fmt.Fprintln(opts.stderr, "usage: libsentra ci-comment [flags] [path]")
		return errUsage
	}
	if target == "" {
		target = "."
	}

	info, err := os.Lstat(target)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink scan target %q", target)
	}

	var baseDir string
	var files []string
	if info.IsDir() {
		safeDir, dErr := resolveSafeWorkspaceDir(target, opts.allowExternalPaths)
		if dErr != nil {
			return dErr
		}
		baseDir = safeDir
		files, err = discover.FindManifests(safeDir, opts.project.ExcludePaths)
		if err != nil {
			return err
		}
	} else {
		files = []string{target}
	}
	if len(files) == 0 {
		return fmt.Errorf("no supported dependency manifests found under %s", target)
	}

	items := make([]output.BatchReportItem, 0, len(files))
	violated := false
	for _, relOrPath := range files {
		fullPath := relOrPath
		displayPath := relOrPath
		if baseDir != "" {
			fullPath = filepath.Join(baseDir, filepath.FromSlash(relOrPath))
		} else {
			displayPath = filepath.Base(relOrPath)
		}
		safePath, pErr := resolveSafeInputPath(fullPath, opts.allowExternalPaths)
		if pErr != nil {
			return pErr
		}
		raw, rErr := readBoundedFile(safePath, api.MaxManifestBytes)
		if rErr != nil {
			return rErr
		}
		resp, sErr := opts.client.ScanManifestWithOptions(ctx, displayPath, "json", opts.trackSnapshot, opts.projectName, raw)
		if sErr != nil {
			return sErr
		}
		var parsed api.BatchScanResult
		if uErr := json.Unmarshal(resp.Body, &parsed); uErr != nil {
			return fmt.Errorf("decode batch response for %s: %w", displayPath, uErr)
		}
		items = append(items, output.BatchReportItem{Path: displayPath, Result: parsed, Raw: resp.Body})
		if policy.CheckBatch(parsed, opts.failOn, opts.ignore) {
			violated = true
		}
	}

	md := output.RenderPRComment(items)
	if err := emitToOutput(opts, func(w io.Writer) error {
		_, wErr := io.WriteString(w, md)
		return wErr
	}); err != nil {
		return err
	}

	if !*dryRunFlag {
		ghRepo := strings.TrimSpace(*ghRepoFlag)
		if ghRepo != "" && *prFlag > 0 {
			tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
			if tok == "" {
				return fmt.Errorf("%w: GITHUB_TOKEN is required to post GitHub PR comments", errUsage)
			}
			if err := upsertGitHubPRComment(ctx, *ghAPIFlag, tok, ghRepo, *prFlag, md); err != nil {
				return err
			}
		} else if strings.TrimSpace(*glProjFlag) != "" && *mrFlag > 0 {
			tok := strings.TrimSpace(os.Getenv("GITLAB_TOKEN"))
			if tok == "" {
				return fmt.Errorf("%w: GITLAB_TOKEN is required to post GitLab MR notes", errUsage)
			}
			if err := upsertGitLabMRNote(ctx, *glAPIFlag, tok, strings.TrimSpace(*glProjFlag), *mrFlag, md); err != nil {
				return err
			}
		}
	}

	if violated {
		return errPolicyFailed
	}
	return nil
}

func validateSCMBaseURL(raw string) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return "", fmt.Errorf("invalid SCM API base URL %q", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return base, nil
	case "http":
		h := strings.ToLower(strings.TrimSpace(u.Hostname()))
		if h == "localhost" {
			return base, nil
		}
		if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
			return base, nil
		}
		return "", fmt.Errorf("SCM API base %q must use https://", raw)
	default:
		return "", fmt.Errorf("SCM API base %q must use https://", raw)
	}
}

func upsertGitHubPRComment(ctx context.Context, apiBase, token, repo string, prNumber int, body string) error {
	base, err := validateSCMBaseURL(apiBase)
	if err != nil {
		return err
	}
	cli := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	listURL := fmt.Sprintf("%s/repos/%s/issues/%d/comments?per_page=100", base, strings.Trim(repo, "/"), prNumber)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "libsentra-cli")
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	_ = resp.Body.Close()

	var existingID int64
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		var comments []struct {
			ID   int64  `json:"id"`
			Body string `json:"body"`
		}
		if json.Unmarshal(raw, &comments) == nil {
			for _, c := range comments {
				if strings.Contains(c.Body, output.PRCommentMarker) {
					existingID = c.ID
					break
				}
			}
		}
	}

	payload, _ := json.Marshal(map[string]string{"body": body})
	method := http.MethodPost
	targetURL := fmt.Sprintf("%s/repos/%s/issues/%d/comments", base, strings.Trim(repo, "/"), prNumber)
	if existingID > 0 {
		method = http.MethodPatch
		targetURL = fmt.Sprintf("%s/repos/%s/issues/comments/%d", base, strings.Trim(repo, "/"), existingID)
	}
	postReq, err := http.NewRequestWithContext(ctx, method, targetURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	postReq.Header.Set("Authorization", "Bearer "+token)
	postReq.Header.Set("Accept", "application/vnd.github+json")
	postReq.Header.Set("Content-Type", "application/json")
	postReq.Header.Set("User-Agent", "libsentra-cli")
	postResp, err := cli.Do(postReq)
	if err != nil {
		return err
	}
	defer postResp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(postResp.Body, 4096))
	if postResp.StatusCode < 200 || postResp.StatusCode >= 300 {
		return fmt.Errorf("GitHub comment API returned HTTP %d", postResp.StatusCode)
	}
	return nil
}

func upsertGitLabMRNote(ctx context.Context, apiBase, token, project string, mrIID int, body string) error {
	base, err := validateSCMBaseURL(apiBase)
	if err != nil {
		return err
	}
	cli := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	escapedProj := url.PathEscape(project)
	listURL := fmt.Sprintf("%s/projects/%s/merge_requests/%d/notes?per_page=100", base, escapedProj, mrIID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("PRIVATE-TOKEN", token)
	req.Header.Set("User-Agent", "libsentra-cli")
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	_ = resp.Body.Close()

	var existingID int64
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		var notes []struct {
			ID   int64  `json:"id"`
			Body string `json:"body"`
		}
		if json.Unmarshal(raw, &notes) == nil {
			for _, n := range notes {
				if strings.Contains(n.Body, output.PRCommentMarker) {
					existingID = n.ID
					break
				}
			}
		}
	}

	payload, _ := json.Marshal(map[string]string{"body": body})
	method := http.MethodPost
	targetURL := fmt.Sprintf("%s/projects/%s/merge_requests/%d/notes", base, escapedProj, mrIID)
	if existingID > 0 {
		method = http.MethodPut
		targetURL = fmt.Sprintf("%s/projects/%s/merge_requests/%d/notes/%d", base, escapedProj, mrIID, existingID)
	}
	postReq, err := http.NewRequestWithContext(ctx, method, targetURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	postReq.Header.Set("PRIVATE-TOKEN", token)
	postReq.Header.Set("Content-Type", "application/json")
	postReq.Header.Set("User-Agent", "libsentra-cli")
	postResp, err := cli.Do(postReq)
	if err != nil {
		return err
	}
	defer postResp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(postResp.Body, 4096))
	if postResp.StatusCode < 200 || postResp.StatusCode >= 300 {
		return fmt.Errorf("GitLab MR note API returned HTTP %d", postResp.StatusCode)
	}
	return nil
}

func envInt(k string) int {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0
	}
	return n
}
