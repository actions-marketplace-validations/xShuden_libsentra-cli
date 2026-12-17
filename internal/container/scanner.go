// Package container inspects OCI and Docker image tar archives cleanly in memory
// without spawning Docker daemons unless explicitly invoked via --docker.
package container

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	maxArchiveBytes    = 512 << 20
	maxLayerBytes      = 256 << 20
	maxFilesScanned    = 50_000
	maxSingleFileBytes = 16 << 20
	maxPackages        = 500
)

var (
	imageRefRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$`)
	pipeShellRe = regexp.MustCompile(`(?i)\b(curl|wget)\b[^\n|]*\|\s*(sh|bash|zsh)\b`)
	secretKeyRe = regexp.MustCompile(`(?i)(AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|HF_TOKEN|SLACK_TOKEN|DOCKER_PASSWORD)`)
	secretValRe = regexp.MustCompile(`(ghp_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{16,}|sk-ant-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16})`)
)

// ImageFinding reports a container configuration or Dockerfile build-history security risk.
type ImageFinding struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"` // critical | high | medium
	Title       string `json:"title"`
	Description string `json:"description"`
	Remediation string `json:"remediation,omitempty"`
}

// AIModelArtifact records an AI/ML model weight file discovered inside an image filesystem.
type AIModelArtifact struct {
	Path   string `json:"path"`
	Format string `json:"format"`
}

// ImageScanResult captures extracted PURLs, AI models, and image config findings.
type ImageScanResult struct {
	ImageName    string            `json:"image_name"`
	LayerCount   int               `json:"layer_count"`
	User         string            `json:"user,omitempty"`
	PURLs        []string          `json:"purls"`
	AIComponents []AIModelArtifact `json:"ai_components,omitempty"`
	Findings     []ImageFinding    `json:"findings,omitempty"`
}

// ValidateImageRef checks that an image reference passed to `docker save` is well-formed.
func ValidateImageRef(ref string) error {
	clean := strings.TrimSpace(ref)
	if clean == "" || strings.HasPrefix(clean, "-") || strings.ContainsAny(clean, " \t\r\n$`|;&><") {
		return errors.New("invalid container image reference")
	}
	if !imageRefRe.MatchString(clean) {
		return errors.New("invalid container image reference format")
	}
	return nil
}

// ExtractImageTar parses a Docker-save or OCI-layout tarball stream into PURLs and security findings.
func ExtractImageTar(r io.Reader) (ImageScanResult, error) {
	entries := make(map[string][]byte)
	tr := tar.NewReader(io.LimitReader(r, maxArchiveBytes+1))
	var totalRead int64
	for count := 0; count < maxFilesScanned; count++ {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return ImageScanResult{}, fmt.Errorf("read image archive: %w", err)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		clean := normalizeArchivePath(hdr.Name)
		if clean == "" {
			continue
		}
		need := isOuterMetadataFile(clean) || strings.HasSuffix(clean, ".tar") || strings.HasSuffix(clean, ".tar.gz") || strings.HasSuffix(clean, ".tgz") || strings.HasPrefix(clean, "blobs/sha256/")
		if !need {
			continue
		}
		limit := int64(maxLayerBytes)
		if hdr.Size >= 0 && totalRead+hdr.Size > maxArchiveBytes {
			return ImageScanResult{}, errors.New("container archive exceeds 512 MiB limit")
		}
		data, err := io.ReadAll(io.LimitReader(tr, limit+1))
		if err != nil {
			return ImageScanResult{}, fmt.Errorf("read entry %s: %w", clean, err)
		}
		if int64(len(data)) > limit {
			return ImageScanResult{}, fmt.Errorf("entry %s exceeds 256 MiB layer limit", clean)
		}
		totalRead += int64(len(data))
		if totalRead > maxArchiveBytes {
			return ImageScanResult{}, errors.New("container archive exceeds 512 MiB limit")
		}
		entries[clean] = data
	}

	imageName, cfgBytes, layerPaths, err := resolveManifestAndLayers(entries)
	if err != nil {
		return ImageScanResult{}, err
	}

	findings, cfgUser := inspectImageConfig(cfgBytes)

	vfs := make(map[string][]byte)
	binaries := make(map[string][]byte)
	modelFiles := make(map[string]string)
	filesScanned := 0

	for _, lp := range layerPaths {
		layerRaw, ok := entries[normalizeArchivePath(lp)]
		if !ok {
			continue
		}
		if err := applyLayer(layerRaw, vfs, binaries, modelFiles, &filesScanned); err != nil {
			return ImageScanResult{}, fmt.Errorf("apply layer %s: %w", lp, err)
		}
	}

	purls := extractPURLsFromVFS(vfs, binaries)
	aiModels := make([]AIModelArtifact, 0, len(modelFiles))
	for p, mf := range modelFiles {
		aiModels = append(aiModels, AIModelArtifact{Path: p, Format: mf})
	}
	sort.Slice(aiModels, func(i, j int) bool {
		return aiModels[i].Path < aiModels[j].Path
	})

	return ImageScanResult{
		ImageName:    imageName,
		LayerCount:   len(layerPaths),
		User:         cfgUser,
		PURLs:        purls,
		AIComponents: aiModels,
		Findings:     findings,
	}, nil
}

func isOuterMetadataFile(p string) bool {
	return p == "manifest.json" || p == "index.json" || p == "oci-layout" || strings.HasSuffix(p, ".json")
}

func normalizeArchivePath(raw string) string {
	p := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	p = strings.TrimPrefix(p, "./")
	p = strings.TrimPrefix(p, "/")
	clean := path.Clean(p)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return ""
	}
	return clean
}

func resolveManifestAndLayers(entries map[string][]byte) (imageName string, cfgBytes []byte, layers []string, err error) {
	if rawManifest, ok := entries["manifest.json"]; ok {
		var manifests []struct {
			Config   string   `json:"Config"`
			RepoTags []string `json:"RepoTags"`
			Layers   []string `json:"Layers"`
		}
		if err := json.Unmarshal(rawManifest, &manifests); err == nil && len(manifests) > 0 {
			m := manifests[0]
			if len(m.RepoTags) > 0 {
				imageName = m.RepoTags[0]
			}
			cfgBytes = entries[normalizeArchivePath(m.Config)]
			return imageName, cfgBytes, m.Layers, nil
		}
	}

	if rawIndex, ok := entries["index.json"]; ok {
		var idx struct {
			Manifests []struct {
				Digest string `json:"digest"`
			} `json:"manifests"`
		}
		if err := json.Unmarshal(rawIndex, &idx); err == nil && len(idx.Manifests) > 0 {
			mKey := ociDigestToPath(idx.Manifests[0].Digest)
			if rawImgMan, ok := entries[mKey]; ok {
				var imgMan struct {
					Config struct {
						Digest string `json:"digest"`
					} `json:"config"`
					Layers []struct {
						Digest string `json:"digest"`
					} `json:"layers"`
				}
				if err := json.Unmarshal(rawImgMan, &imgMan); err == nil {
					cfgBytes = entries[ociDigestToPath(imgMan.Config.Digest)]
					for _, l := range imgMan.Layers {
						layers = append(layers, ociDigestToPath(l.Digest))
					}
					return "oci-image", cfgBytes, layers, nil
				}
			}
		}
	}

	return "", nil, nil, errors.New("unsupported container archive: missing Docker manifest.json or OCI index.json")
}

func ociDigestToPath(digest string) string {
	alg, hexDigest, ok := strings.Cut(strings.TrimSpace(digest), ":")
	if !ok {
		return ""
	}
	return normalizeArchivePath("blobs/" + alg + "/" + hexDigest)
}

func inspectImageConfig(cfgBytes []byte) ([]ImageFinding, string) {
	if len(cfgBytes) == 0 {
		return nil, ""
	}
	var cfg struct {
		Config struct {
			User string   `json:"User"`
			Env  []string `json:"Env"`
		} `json:"config"`
		History []struct {
			CreatedBy string `json:"created_by"`
		} `json:"history"`
	}
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		return nil, ""
	}

	var findings []ImageFinding
	user := strings.TrimSpace(cfg.Config.User)
	lowerUser := strings.ToLower(user)
	if user == "" || lowerUser == "0" || lowerUser == "root" || strings.HasPrefix(lowerUser, "root:") || strings.HasPrefix(lowerUser, "0:") {
		findings = append(findings, ImageFinding{
			RuleID:      "IMG-001",
			Severity:    "high",
			Title:       "Container runs as privileged root user",
			Description: fmt.Sprintf("Image Config.User resolves to %q rather than a dedicated non-root UID.", fallbackStr(user, "<empty/root>")),
			Remediation: "Set a non-root numeric USER (for example `USER 65532:65532`) in your Dockerfile.",
		})
	}

	var leakedKeys []string
	for _, entry := range cfg.Config.Env {
		k, v, ok := strings.Cut(entry, "=")
		if !ok || strings.TrimSpace(v) == "" {
			continue
		}
		if secretKeyRe.MatchString(k) || secretValRe.MatchString(v) {
			leakedKeys = append(leakedKeys, k)
		}
	}
	if len(leakedKeys) > 0 {
		findings = append(findings, ImageFinding{
			RuleID:      "IMG-002",
			Severity:    "critical",
			Title:       "Hardcoded credential or API token baked into image environment",
			Description: fmt.Sprintf("Image Config.Env exposes sensitive environment variable(s): %s.", strings.Join(leakedKeys, ", ")),
			Remediation: "Remove build-time secrets from ENV/ARG instructions, rotate exposed keys, and inject secrets at runtime.",
		})
	}

	for _, h := range cfg.History {
		if pipeShellRe.MatchString(h.CreatedBy) {
			findings = append(findings, ImageFinding{
				RuleID:      "IMG-003",
				Severity:    "high",
				Title:       "Dockerfile history executes remote script via curl/wget pipe-to-shell",
				Description: "Image layer history contains a remote `curl|wget ... | sh|bash` build step without checksum verification.",
				Remediation: "Download release artifacts, verify SHA-256 digests or signatures, and then install locally.",
			})
			break
		}
	}

	return findings, user
}

func fallbackStr(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func applyLayer(layerRaw []byte, vfs, binaries map[string][]byte, modelFiles map[string]string, filesScanned *int) error {
	var tarStream io.Reader = bytes.NewReader(layerRaw)
	if len(layerRaw) >= 2 && layerRaw[0] == 0x1f && layerRaw[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(layerRaw))
		if err != nil {
			return err
		}
		defer gz.Close()
		tarStream = io.LimitReader(gz, maxLayerBytes)
	}

	tr := tar.NewReader(tarStream)
	for {
		if *filesScanned >= maxFilesScanned {
			return nil
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		*filesScanned++

		clean := normalizeArchivePath(hdr.Name)
		if clean == "" || hdr.Typeflag == tar.TypeDir {
			continue
		}

		dir := path.Dir(clean)
		if dir == "." {
			dir = ""
		}
		base := path.Base(clean)

		if base == ".wh..wh..opq" {
			prefix := dir
			if prefix != "" {
				prefix += "/"
			}
			removeVFSByPrefix(vfs, binaries, modelFiles, prefix)
			continue
		}
		if strings.HasPrefix(base, ".wh.") {
			target := strings.TrimPrefix(base, ".wh.")
			fullTarget := target
			if dir != "" {
				fullTarget = dir + "/" + target
			}
			delete(vfs, fullTarget)
			delete(binaries, fullTarget)
			delete(modelFiles, fullTarget)
			removeVFSByPrefix(vfs, binaries, modelFiles, fullTarget+"/")
			continue
		}

		if mf := detectModelFormat(clean); mf != "" {
			modelFiles[clean] = mf
			continue
		}

		isMeta := isPackageMetaFile(clean)
		mayELF := hdr.Size >= 64 && hdr.Size <= maxSingleFileBytes && !isMeta && strings.Contains(clean, "bin/")
		if !isMeta && !mayELF {
			continue
		}

		data, err := io.ReadAll(io.LimitReader(tr, maxSingleFileBytes+1))
		if err != nil {
			return err
		}
		if int64(len(data)) > maxSingleFileBytes {
			continue
		}
		if isMeta {
			vfs[clean] = data
		} else if len(data) >= 4 && bytes.Equal(data[:4], []byte("\x7fELF")) {
			binaries[clean] = data
		}
	}
	return nil
}

func removeVFSByPrefix(vfs, binaries map[string][]byte, modelFiles map[string]string, prefix string) {
	for k := range vfs {
		if strings.HasPrefix(k, prefix) {
			delete(vfs, k)
		}
	}
	for k := range binaries {
		if strings.HasPrefix(k, prefix) {
			delete(binaries, k)
		}
	}
	for k := range modelFiles {
		if strings.HasPrefix(k, prefix) {
			delete(modelFiles, k)
		}
	}
}

func isPackageMetaFile(clean string) bool {
	lower := strings.ToLower(clean)
	base := path.Base(lower)
	switch {
	case base == "package.json" && strings.Contains(lower, "node_modules/"):
		return true
	case strings.HasSuffix(lower, ".dist-info/metadata") || strings.HasSuffix(lower, ".egg-info/pkg-info"):
		return true
	case strings.HasSuffix(lower, "vendor/composer/installed.json"):
		return true
	case base == "go.mod" || base == "cargo.lock":
		return true
	case strings.HasSuffix(lower, ".gemspec") && strings.Contains(lower, "specifications/"):
		return true
	case base == "pom.properties" && strings.Contains(lower, "meta-inf/maven/"):
		return true
	default:
		return false
	}
}

func detectModelFormat(clean string) string {
	ext := strings.ToLower(path.Ext(clean))
	switch ext {
	case ".pkl", ".pickle":
		return "pickle"
	case ".pt", ".pth":
		return "pytorch"
	case ".gguf":
		return "gguf"
	case ".onnx":
		return "onnx"
	case ".keras", ".h5", ".hdf5":
		return "keras"
	case ".safetensors":
		return "safetensors"
	default:
		return ""
	}
}

func extractPURLsFromVFS(vfs, binaries map[string][]byte) []string {
	seen := make(map[string]struct{})
	add := func(p string) {
		if len(seen) >= maxPackages || p == "" {
			return
		}
		seen[p] = struct{}{}
	}

	for p, raw := range vfs {
		lower := strings.ToLower(p)
		base := path.Base(lower)
		switch {
		case base == "package.json" && strings.Contains(lower, "node_modules/"):
			var pkg struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			}
			if json.Unmarshal(raw, &pkg) == nil && pkg.Name != "" && pkg.Version != "" {
				add(buildNPMCanonicalPURL(pkg.Name, pkg.Version))
			}
		case strings.HasSuffix(lower, ".dist-info/metadata") || strings.HasSuffix(lower, ".egg-info/pkg-info"):
			name, ver := parsePythonDistMetadata(raw)
			if name != "" && ver != "" {
				add("pkg:pypi/" + strings.ToLower(strings.ReplaceAll(name, "_", "-")) + "@" + ver)
			}
		case strings.HasSuffix(lower, "vendor/composer/installed.json"):
			for _, cp := range parseComposerInstalled(raw) {
				add(cp)
			}
		case base == "pom.properties":
			g, a, v := parsePOMProperties(raw)
			if g != "" && a != "" && v != "" {
				add("pkg:maven/" + g + "/" + a + "@" + v)
			}
		case strings.HasSuffix(lower, ".gemspec"):
			name, ver := parseGemspecMeta(raw)
			if name != "" && ver != "" {
				add("pkg:gem/" + name + "@" + ver)
			}
		}
	}

	for _, binRaw := range binaries {
		bi, err := buildinfo.Read(bytes.NewReader(binRaw))
		if err != nil || bi == nil {
			continue
		}
		for _, dep := range bi.Deps {
			if dep.Path != "" && dep.Version != "" && dep.Version != "(devel)" {
				add("pkg:golang/" + dep.Path + "@" + dep.Version)
			}
		}
	}

	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func buildNPMCanonicalPURL(name, version string) string {
	name = strings.TrimSpace(name)
	version = strings.TrimSpace(version)
	if strings.HasPrefix(name, "@") {
		scope, pkg, ok := strings.Cut(name, "/")
		if ok {
			return "pkg:npm/%40" + scope[1:] + "/" + pkg + "@" + version
		}
	}
	return "pkg:npm/" + name + "@" + version
}

func parsePythonDistMetadata(raw []byte) (name, ver string) {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			break
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "name":
				name = strings.TrimSpace(v)
			case "version":
				ver = strings.TrimSpace(v)
			}
		}
	}
	return name, ver
}

func parseComposerInstalled(raw []byte) []string {
	var wrapper struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
	}
	var out []string
	if json.Unmarshal(raw, &wrapper) == nil && len(wrapper.Packages) > 0 {
		for _, p := range wrapper.Packages {
			if p.Name != "" && p.Version != "" {
				out = append(out, "pkg:composer/"+p.Name+"@"+p.Version)
			}
		}
		return out
	}
	var arr []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal(raw, &arr) == nil {
		for _, p := range arr {
			if p.Name != "" && p.Version != "" {
				out = append(out, "pkg:composer/"+p.Name+"@"+p.Version)
			}
		}
	}
	return out
}

func parsePOMProperties(raw []byte) (groupID, artifactID, version string) {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			switch strings.TrimSpace(k) {
			case "groupId":
				groupID = strings.TrimSpace(v)
			case "artifactId":
				artifactID = strings.TrimSpace(v)
			case "version":
				version = strings.TrimSpace(v)
			}
		}
	}
	return
}

func parseGemspecMeta(raw []byte) (name, ver string) {
	s := string(raw)
	if m := regexp.MustCompile(`\.name\s*=\s*['"]([^'"]+)['"]`).FindStringSubmatch(s); len(m) == 2 {
		name = m[1]
	}
	if m := regexp.MustCompile(`\.version\s*=\s*['"]([^'"]+)['"]`).FindStringSubmatch(s); len(m) == 2 {
		ver = m[1]
	}
	return
}

// BuildCycloneDX serializes ImageScanResult into a CycloneDX 1.6 BOM suitable
// for submission to POST /api/v1/batch/manifest.
func BuildCycloneDX(imageName string, res ImageScanResult) ([]byte, error) {
	name := strings.TrimSpace(imageName)
	if name == "" {
		name = fallbackStr(res.ImageName, "container-image")
	}

	type cdxProp struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	type cdxComp struct {
		Type       string    `json:"type"`
		BOMRef     string    `json:"bom-ref,omitempty"`
		Name       string    `json:"name"`
		Version    string    `json:"version,omitempty"`
		PURL       string    `json:"purl,omitempty"`
		Properties []cdxProp `json:"properties,omitempty"`
	}

	comps := make([]cdxComp, 0, len(res.PURLs)+len(res.AIComponents))
	for _, p := range res.PURLs {
		compName, compVer := splitPURLNameVersion(p)
		comps = append(comps, cdxComp{
			Type:    "library",
			BOMRef:  p,
			Name:    compName,
			Version: compVer,
			PURL:    p,
		})
	}
	for idx, ai := range res.AIComponents {
		comps = append(comps, cdxComp{
			Type:   "machine-learning-model",
			BOMRef: "ai-model-" + strconv.Itoa(idx+1),
			Name:   path.Base(ai.Path),
			Properties: []cdxProp{
				{Name: "libsentra:model_format", Value: ai.Format},
				{Name: "libsentra:container_path", Value: ai.Path},
			},
		})
	}

	doc := map[string]any{
		"$schema":     "http://cyclonedx.org/schema/bom-1.6.schema.json",
		"bomFormat":   "CycloneDX",
		"specVersion": "1.6",
		"version":     1,
		"metadata": map[string]any{
			"component": map[string]any{
				"type": "container",
				"name": name,
			},
		},
		"components": comps,
	}
	return json.Marshal(doc)
}

func splitPURLNameVersion(raw string) (string, string) {
	withoutScheme := strings.TrimPrefix(raw, "pkg:")
	if idx := strings.IndexByte(withoutScheme, '/'); idx >= 0 {
		rest := withoutScheme[idx+1:]
		if nv, ver, ok := strings.Cut(rest, "@"); ok {
			return strings.ReplaceAll(nv, "%40", "@"), ver
		}
		return strings.ReplaceAll(rest, "%40", "@"), ""
	}
	return raw, ""
}
