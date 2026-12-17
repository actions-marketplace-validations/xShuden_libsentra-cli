// Package discover locates dependency manifests and lockfiles inside a workspace.
package discover

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

var defaultIgnoredDirs = map[string]struct{}{
	".git":          {},
	"node_modules":  {},
	"vendor":        {},
	".venv":         {},
	"venv":          {},
	"target":        {},
	"dist":          {},
	"build":         {},
	"bin":           {},
	"obj":           {},
	"__pycache__":   {},
	".tox":          {},
	".mypy_cache":   {},
	".pytest_cache": {},
	".gradle":       {},
	".idea":         {},
	".vscode":       {},
}

// IsManifestFilename reports whether base matches a supported dependency manifest or lockfile.
func IsManifestFilename(name string) bool {
	base := strings.ToLower(strings.TrimSpace(filepath.Base(name)))
	if base == "" {
		return false
	}
	switch base {
	case "package-lock.json",
		"npm-shrinkwrap.json",
		"requirements.txt",
		"pom.xml",
		"gemfile.lock",
		"go.mod",
		"go.sum",
		"packages.lock.json",
		"directory.packages.props",
		"cargo.lock",
		"composer.lock",
		"pubspec.lock",
		"bom.json",
		"sbom.json",
		"aibom.json",
		"mlbom.json",
		".gitlab-ci.yml",
		".gitlab-ci.yaml",
		"bitbucket-pipelines.yml",
		"bitbucket-pipelines.yaml",
		"azure-pipelines.yml",
		"azure-pipelines.yaml",
		".azure-pipelines.yml",
		".azure-pipelines.yaml",
		"jenkinsfile":
		return true
	}
	if strings.HasSuffix(base, ".packages.lock.json") ||
		strings.HasSuffix(base, ".csproj") ||
		strings.HasSuffix(base, ".cdx.json") ||
		strings.HasSuffix(base, ".cyclonedx.json") ||
		strings.HasSuffix(base, ".spdx.json") ||
		strings.HasSuffix(base, ".jenkinsfile") {
		return true
	}
	if strings.HasPrefix(base, "requirements-") && strings.HasSuffix(base, ".txt") {
		return true
	}
	return false
}

// IsWorkflowPath reports whether relSlash points to a GitHub Actions workflow YAML file.
func IsWorkflowPath(relSlash string) bool {
	lower := strings.ToLower(strings.TrimSpace(filepath.ToSlash(relSlash)))
	if !(strings.HasPrefix(lower, ".github/workflows/") || strings.Contains(lower, "/.github/workflows/")) {
		return false
	}
	return strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")
}

// FindManifests walks root recursively and returns sorted relative paths of supported manifests.
func FindManifests(root string, excludePatterns []string) ([]string, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(absRoot)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{absRoot}, nil
	}

	excludes := normalizePatterns(excludePatterns)
	var found []string
	walkErr := filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, relErr := filepath.Rel(absRoot, p)
		if relErr != nil {
			return relErr
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == "." {
			return nil
		}

		if d.IsDir() {
			base := strings.ToLower(d.Name())
			if _, ignored := defaultIgnoredDirs[base]; ignored {
				return filepath.SkipDir
			}
			if matchesAnyExclude(relSlash, excludes) {
				return filepath.SkipDir
			}
			return nil
		}

		if !d.Type().IsRegular() {
			return nil
		}
		if matchesAnyExclude(relSlash, excludes) {
			return nil
		}
		if IsManifestFilename(d.Name()) || IsWorkflowPath(relSlash) {
			found = append(found, relSlash)
		}
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}

	sort.Strings(found)
	return found, nil
}

func normalizePatterns(raw []string) []string {
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		clean := strings.TrimSpace(filepath.ToSlash(p))
		clean = strings.TrimPrefix(clean, "./")
		clean = strings.TrimSuffix(clean, "/")
		if clean != "" {
			out = append(out, clean)
		}
	}
	return out
}

func matchesAnyExclude(relSlash string, patterns []string) bool {
	for _, pat := range patterns {
		if relSlash == pat || strings.HasPrefix(relSlash, pat+"/") {
			return true
		}
		if ok, err := path.Match(pat, relSlash); err == nil && ok {
			return true
		}
		if ok, err := path.Match(pat, path.Base(relSlash)); err == nil && ok {
			return true
		}
	}
	return false
}
