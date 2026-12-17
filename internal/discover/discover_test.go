package discover

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestFindManifestsSkipsIgnoredAndAppliesExcludes(t *testing.T) {
	root := t.TempDir()
	files := []string{
		"package-lock.json",
		"backend/requirements.txt",
		"backend/requirements-dev.txt",
		".github/workflows/ci.yml",
		".github/workflows/release.yaml",
		".gitlab-ci.yml",
		"bitbucket-pipelines.yml",
		"azure-pipelines.yml",
		"deploy/Jenkinsfile",
		"rust/Cargo.lock",
		"php/composer.lock",
		"dart/pubspec.lock",
		"bom.json",
		"sbom/app.cdx.json",
		"sbom/service.spdx.json",
		"dotnet/App.csproj",
		"node_modules/evil/package-lock.json",
		"vendor/cache/composer.lock",
		".git/hooks/requirements.txt",
		"examples/demo/go.mod",
		"examples/.github/workflows/demo.yml",
		"README.md",
	}
	for _, rel := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("test"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	got, err := FindManifests(root, []string{"examples/**"})
	if err != nil {
		t.Fatalf("FindManifests failed: %v", err)
	}
	want := []string{
		".github/workflows/ci.yml",
		".github/workflows/release.yaml",
		".gitlab-ci.yml",
		"azure-pipelines.yml",
		"backend/requirements-dev.txt",
		"backend/requirements.txt",
		"bitbucket-pipelines.yml",
		"bom.json",
		"dart/pubspec.lock",
		"deploy/Jenkinsfile",
		"dotnet/App.csproj",
		"package-lock.json",
		"php/composer.lock",
		"rust/Cargo.lock",
		"sbom/app.cdx.json",
		"sbom/service.spdx.json",
	}
	// Note: examples/demo/go.mod has examples/demo relative path; verify prefix exclusion too.
	got2, err := FindManifests(root, []string{"examples"})
	if err != nil {
		t.Fatalf("FindManifests prefix exclude failed: %v", err)
	}
	if !reflect.DeepEqual(got2, want) {
		t.Fatalf("FindManifests(examples) = %v, want %v (glob got=%v)", got2, want, got)
	}
}
