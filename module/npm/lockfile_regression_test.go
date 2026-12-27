package npm

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/scanerr"
)

func scanLockFixture(t *testing.T, data []byte, paired bool) ([]model.Module, error) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, LockFileName), data, 0600); err != nil {
		t.Fatal(err)
	}
	if paired {
		var lock struct{ Packages map[string]json.RawMessage }
		_ = json.Unmarshal(data, &lock)
		manifest := lock.Packages[""]
		if len(manifest) == 0 {
			manifest = []byte("{\"name\":\"demo\"}")
		}
		if err := os.WriteFile(filepath.Join(dir, PackageFileName), manifest, 0600); err != nil {
			t.Fatal(err)
		}
	}
	task := &model.ScanTask{ProjectPath: dir}
	ctx := model.WithInspectionTask(context.Background(), task.BuildInspectionTask(dir))
	ctx = context.WithValue(ctx, model.BasePathKey, filepath.Join(filepath.Dir(dir), "base"))
	if !(Inspector{}).CheckDir(ctx, dir) {
		t.Fatal("npm project was not discovered")
	}
	return ScanNpmProject(ctx)
}

func TestLockfileNestedResolution(t *testing.T) {
	data, err := os.ReadFile("testdata/lockfile-nested.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []int{2, 3} {
		for _, paired := range []bool{false, true} {
			t.Run(fmt.Sprintf("v%d/paired=%v", version, paired), func(t *testing.T) {
				contents := []byte(strings.Replace(string(data), "\"lockfileVersion\": 3", fmt.Sprintf("\"lockfileVersion\": %d", version), 1))
				modules, err := scanLockFixture(t, contents, paired)
				if err != nil || len(modules) != 1 {
					t.Fatalf("modules=%v err=%v", modules, err)
				}
				child := func(items []model.DependencyItem, name string) model.DependencyItem {
					for _, n := range items {
						if n.CompName == name {
							return n
						}
					}
					t.Fatalf("missing %s", name)
					return model.DependencyItem{}
				}
				a := child(child(modules[0].Dependencies, "wrapper-a").Dependencies, "common")
				b := child(child(modules[0].Dependencies, "wrapper-b").Dependencies, "common")
				if child(a.Dependencies, "lodash").CompVersion != "4.17.20" || child(b.Dependencies, "lodash").CompVersion != "4.17.21" {
					t.Fatal("nested dependency versions lost")
				}
				var walk func([]model.DependencyItem)
				walk = func(items []model.DependencyItem) {
					for _, n := range items {
						if n.CompName == "shared" && (!n.IsOnline.Valid || !n.IsOnline.Value) {
							t.Error("runtime dependency classified as development-only")
						}
						if n.CompName == "shared" && n.DevOnly {
							t.Error("runtime dependency marked DevOnly")
						}
						if n.CompName == "dev-tool" && n.IsOnline.Value {
							t.Error("development classification lost")
						}
						if n.CompName == "dev-tool" && !n.DevOnly {
							t.Error("development dependency not marked DevOnly")
						}
						walk(n.Dependencies)
					}
				}
				walk(modules[0].Dependencies)
			})
		}
	}
}

func TestLockfileWorkspaceWithoutManifests(t *testing.T) {
	data, err := os.ReadFile("testdata/lockfile-workspace.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []int{2, 3} {
		contents := []byte(strings.Replace(string(data), "\"lockfileVersion\": 3", fmt.Sprintf("\"lockfileVersion\": %d", version), 1))
		modules, err := scanLockFixture(t, contents, false)
		if err != nil || len(modules) != 1 {
			t.Fatalf("v%d modules=%v err=%v", version, modules, err)
		}
		found := false
		for _, n := range modules[0].Dependencies {
			found = found || n.CompName == "lodash" && n.CompVersion == "4.17.21"
		}
		if !found {
			t.Fatalf("v%d workspace dependency missing", version)
		}
	}
}

func TestInvalidLockfileErrors(t *testing.T) {
	cases := []struct{ name, data string }{
		{"null-legacy-dependencies", "{\"name\":\"demo\",\"lockfileVersion\":1,\"dependencies\":null}"},
		{"invalid-json", "{"},
		{"null-document", "null"},
		{"missing-version", "{\"packages\":{\"\":{}}}"},
		{"unknown-version", "{\"lockfileVersion\":4,\"packages\":{\"\":{}}}"},
		{"wrong-version-type", "{\"lockfileVersion\":\"3\",\"packages\":{\"\":{}}}"},
		{"missing-root-v2", "{\"lockfileVersion\":2,\"packages\":{\"node_modules/lodash\":{\"version\":\"4.17.21\"}}}"},
		{"missing-root-v3", "{\"lockfileVersion\":3,\"packages\":{\"node_modules/lodash\":{\"version\":\"4.17.21\"}}}"},
		{"null-root", "{\"lockfileVersion\":3,\"packages\":{\"\":null}}"},
		{"null-package", "{\"lockfileVersion\":3,\"packages\":{\"\":{},\"node_modules/lodash\":null}}"},
		{"null-legacy-package", "{\"lockfileVersion\":1,\"dependencies\":{\"lodash\":null}}"},
		{"missing-package-version", "{\"lockfileVersion\":3,\"packages\":{\"\":{},\"node_modules/lodash\":{}}}"},
		{"missing-required-dependency", "{\"lockfileVersion\":3,\"packages\":{\"\":{\"dependencies\":{\"lodash\":\"4.17.21\"}}}}"},
		{"broken-link", "{\"lockfileVersion\":3,\"packages\":{\"\":{},\"node_modules/app\":{\"link\":true,\"resolved\":\"packages/missing\"}}}"},
	}
	for _, tc := range cases {
		for _, paired := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/paired=%v", tc.name, paired), func(t *testing.T) {
				if _, err := scanLockFixture(t, []byte(tc.data), paired); err == nil {
					t.Fatal("invalid lockfile accepted")
				}
			})
		}
	}
}

func TestEmptyLockfile(t *testing.T) {
	for _, data := range []string{
		"{\"name\":\"empty\",\"lockfileVersion\":1}",
		"{\"lockfileVersion\":2,\"packages\":{\"\":{}}}",
		"{\"lockfileVersion\":3,\"packages\":{\"\":{}}}",
	} {
		modules, err := scanLockFixture(t, []byte(data), false)
		if err != nil || len(modules) != 1 || len(modules[0].Dependencies) != 0 {
			t.Fatalf("empty project rejected: %v %v", modules, err)
		}
	}
}

func TestV1LockfileMarksDevOnlyAndKeepsProductionSharedPackages(t *testing.T) {
	lockfile := []byte(`{"lockfileVersion":1,"dependencies":{"runtime":{"version":"1.0.0","requires":{"shared":"1.0.0"}},"shared":{"version":"1.0.0"},"dev-tool":{"version":"1.0.0","dev":true,"requires":{"dev-transitive":"1.0.0"}},"dev-transitive":{"version":"1.0.0","dev":true}}}`)
	packageFile := &pkgFile{
		Dependencies: map[string]string{
			"runtime": "1.0.0",
			"shared":  "1.0.0",
		},
		DevDependencies: map[string]string{
			"dev-tool": "1.0.0",
			"shared":   "1.0.0",
		},
	}
	dependencies, err := processV1Lockfile(lockfile, packageFile)
	if err != nil {
		t.Fatal(err)
	}

	var visit func([]model.DependencyItem)
	seen := make(map[string]bool)
	visit = func(items []model.DependencyItem) {
		for _, dependency := range items {
			if dependency.CompName == "shared" {
				if dependency.DevOnly {
					t.Error("shared package reachable from production marked DevOnly")
				}
				seen["shared"] = true
			}
			if dependency.CompName == "dev-tool" || dependency.CompName == "dev-transitive" {
				if !dependency.DevOnly {
					t.Errorf("development package %q not marked DevOnly", dependency.CompName)
				}
				seen[dependency.CompName] = true
			}
			visit(dependency.Dependencies)
		}
	}
	visit(dependencies)
	for _, name := range []string{"shared", "dev-tool", "dev-transitive"} {
		if !seen[name] {
			t.Errorf("expected dependency %q was not found", name)
		}
	}
}

func TestCheckDirSkipsAmbiguousLockfilesWithoutManifest(t *testing.T) {
	dir := t.TempDir()
	for name, data := range map[string]string{
		LockFileName: "{}",
		"yarn.lock":  "# yarn lockfile v1",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if (Inspector{}).CheckDir(context.Background(), dir) {
		t.Fatal("ambiguous lockfiles without package.json were treated as an npm project")
	}
}

func TestManifestOnlyFallbackKeepsRangesUnresolvedAndAddsWarning(t *testing.T) {
	dir := t.TempDir()
	manifest := `{"name":"demo","dependencies":{"express":"^4.18.0","shared":"^1.0.0"},"devDependencies":{"vite":"^5.0.0","shared":"^2.0.0"}}`
	if err := os.WriteFile(filepath.Join(dir, PackageFileName), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}

	task := &model.ScanTask{ProjectPath: dir, Build: model.BuildOff}
	ctx := scanerr.WithCtx(context.Background())
	ctx = model.WithInspectionTask(ctx, task.BuildInspectionTask(dir))
	ctx = context.WithValue(ctx, model.BasePathKey, filepath.Join(filepath.Dir(dir), "base"))
	modules, err := ScanNpmProject(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(modules) != 1 || len(modules[0].Dependencies) != 4 {
		t.Fatalf("modules=%v, want three selected dependencies with four raw declarations", modules)
	}
	dependencies := make(map[string]model.DependencyItem, len(modules[0].Dependencies))
	for _, dependency := range modules[0].Dependencies {
		dependencies[dependency.CompName] = dependency
	}
	if len(dependencies) != 3 {
		t.Fatalf("selected dependencies=%+v", dependencies)
	}
	sharedDeclarations := 0
	for _, dependency := range modules[0].Dependencies {
		if dependency.CompName == "shared" && dependency.Declaration != nil {
			sharedDeclarations++
		}
	}
	if sharedDeclarations != 2 {
		t.Fatalf("shared raw declarations=%d", sharedDeclarations)
	}
	for name, expected := range map[string]struct {
		version string
		devOnly bool
	}{
		"express": {version: "^4.18.0"},
		"shared":  {version: "^1.0.0"},
		"vite":    {version: "^5.0.0", devOnly: true},
	} {
		dependency, ok := dependencies[name]
		if !ok {
			t.Fatalf("missing dependency %q", name)
		}
		if dependency.CompVersion != "" || dependency.DeclaredVersion != expected.version {
			t.Errorf("%s versions = (%q, %q), want unresolved version and declaration %q", name, dependency.CompVersion, dependency.DeclaredVersion, expected.version)
		}
		if dependency.DevOnly != expected.devOnly {
			t.Errorf("%s DevOnly = %t, want %t", name, dependency.DevOnly, expected.devOnly)
		}
	}
	warnings := scanerr.GetAll(ctx)
	if len(warnings) != 1 || warnings[0].Kind != scanerr.KindNpmManifestOnly {
		t.Fatalf("warnings=%v, want npm manifest-only warning", warnings)
	}
}
