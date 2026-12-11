package yarn

import (
	"context"
	"embed"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/scanerr"
)

//go:embed testdata/fixtures/*
var yarnLockFixtures embed.FS

func TestAnalyzeYarnDep_WithPreparedFixtures(t *testing.T) {
	testCases := []struct {
		name          string
		fixturePath   string
		dependency    string
		rangeVersion  string
		expectVersion string
		expectChild   []string
	}{
		{
			name:          "v1 lockfile",
			fixturePath:   "testdata/fixtures/101",
			dependency:    "accepts",
			rangeVersion:  "~1.3.3",
			expectVersion: "1.3.3",
			expectChild:   []string{"mime-types", "negotiator"},
		},
		{
			name:          "metadata version 4",
			fixturePath:   "testdata/fixtures/401",
			dependency:    "chalk",
			rangeVersion:  "^2.4.1",
			expectVersion: "2.4.2",
		},
		{
			name:          "metadata version 7",
			fixturePath:   "testdata/fixtures/701",
			dependency:    "@actions/core",
			rangeVersion:  "^1.2.6",
			expectVersion: "1.2.6",
		},
		{
			name:          "metadata version 8",
			fixturePath:   "testdata/fixtures/801",
			dependency:    "@antfu/install-pkg",
			rangeVersion:  "^0.1.1",
			expectVersion: "0.1.1",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			lockData, e := yarnLockFixtures.ReadFile(tc.fixturePath)
			assert.NoError(t, e)

			dir := t.TempDir()
			e = os.WriteFile(filepath.Join(dir, "yarn.lock"), lockData, 0o600)
			assert.NoError(t, e)

			pkg := map[string]any{
				"name":    "ut-yarn",
				"version": "1.0.0",
				"dependencies": map[string]string{
					tc.dependency: tc.rangeVersion,
				},
			}
			pkgData, e := json.Marshal(pkg)
			assert.NoError(t, e)
			e = os.WriteFile(filepath.Join(dir, "package.json"), pkgData, 0o600)
			assert.NoError(t, e)

			deps, e := analyzeYarnDep(context.Background(), dir)
			assert.NoError(t, e)
			assert.NotEmpty(t, deps)

			root := findDepByName(deps, tc.dependency)
			if assert.NotNil(t, root) {
				assert.Equal(t, tc.expectVersion, root.Version)
				for _, child := range tc.expectChild {
					assert.Contains(t, depNames(root.Children), child)
				}
			}
		})
	}
}

func TestMapToModelLeavesOnlineStatusUnspecified(t *testing.T) {
	deps := mapToModel([]Dep{{Name: "express", Version: "4.17.1"}})
	if len(deps) != 1 {
		t.Fatalf("mapped dependencies = %d, want 1", len(deps))
	}
	if deps[0].IsOnline.Valid {
		t.Fatalf("Yarn dependency online status was set to %t; want unspecified", deps[0].IsOnline.Value)
	}
}

func TestInspectProjectSkipsLockfileWithoutManifest(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "yarn.lock"), []byte("# yarn lockfile v1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	task := &model.ScanTask{ProjectPath: dir}
	ctx := scanerr.WithCtx(context.Background())
	ctx = model.WithInspectionTask(ctx, task.BuildInspectionTask(dir))

	if err := (Inspector{}).InspectProject(ctx); err != nil {
		t.Fatalf("InspectProject returned error: %v", err)
	}
	if len(task.Modules) != 0 {
		t.Fatalf("modules=%v, want no module for lockfile without manifest", task.Modules)
	}
	warnings := scanerr.GetAll(ctx)
	if len(warnings) != 1 || warnings[0].Kind != scanerr.KindYarnManifestMissing {
		t.Fatalf("warnings=%v, want yarn manifest-missing warning", warnings)
	}
}

func TestParseYarnLockYaml_SplitsCombinedSelectors(t *testing.T) {
	data, e := yarnLockFixtures.ReadFile("testdata/fixtures/801")
	assert.NoError(t, e)

	berry, e := parseYarnLockYamlWithIndex(string(data))
	assert.NoError(t, e)
	lockfile := berry.Lockfile
	assert.NotEmpty(t, lockfile)
	assert.Contains(t, lockfile, "@ampproject/remapping@npm:^2.2.0")
	assert.Contains(t, lockfile, "@ampproject/remapping@npm:^2.2.1")
	// Compatibility index for dependency edges like "name@^x".
	assert.Equal(t, "@ampproject/remapping@npm:^2.2.0", berry.Index[berryIndexKey("@ampproject/remapping", "^2.2.0")])
	assert.Equal(t, "@ampproject/remapping@npm:^2.2.1", berry.Index[berryIndexKey("@ampproject/remapping", "^2.2.1")])
}

func TestParseYarnLockYaml_ProtocolAliases(t *testing.T) {
	lockYml := `
"foo@workspace:^":
  version: 1.0.0
  dependencies: {}
`
	berry, e := parseYarnLockYamlWithIndex(lockYml)
	assert.NoError(t, e)
	lockfile := berry.Lockfile
	assert.Contains(t, lockfile, "foo@workspace:^")
	assert.Equal(t, "foo@workspace:^", berry.Index[berryIndexKey("foo", "^")])
}

func TestAnalyzeYarnDep_RoundTripStable(t *testing.T) {
	testCases := []struct {
		name         string
		fixturePath  string
		dependencies map[string]string
	}{
		{
			name:        "v1",
			fixturePath: "testdata/fixtures/101",
			dependencies: map[string]string{
				"accepts": "~1.3.3",
			},
		},
		{
			name:        "metadata-v4",
			fixturePath: "testdata/fixtures/401",
			dependencies: map[string]string{
				"chalk": "^2.4.1",
			},
		},
		{
			name:        "metadata-v7",
			fixturePath: "testdata/fixtures/701",
			dependencies: map[string]string{
				"@actions/core": "^1.2.6",
			},
		},
		{
			name:        "metadata-v8",
			fixturePath: "testdata/fixtures/801",
			dependencies: map[string]string{
				"@antfu/install-pkg": "^0.1.1",
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			lockData, e := yarnLockFixtures.ReadFile(tc.fixturePath)
			assert.NoError(t, e)

			dir := t.TempDir()
			e = os.WriteFile(filepath.Join(dir, "yarn.lock"), lockData, 0o600)
			assert.NoError(t, e)

			pkg := map[string]any{
				"name":         "ut-yarn-roundtrip",
				"version":      "1.0.0",
				"dependencies": tc.dependencies,
			}
			pkgData, e := json.Marshal(pkg)
			assert.NoError(t, e)
			e = os.WriteFile(filepath.Join(dir, "package.json"), pkgData, 0o600)
			assert.NoError(t, e)

			var baseline string
			for i := 0; i < 10; i++ {
				deps, e := analyzeYarnDep(context.Background(), dir)
				assert.NoError(t, e)
				assert.NotEmpty(t, deps)

				normalized := normalizeDeps(deps)
				raw, e := json.Marshal(normalized)
				assert.NoError(t, e)
				if i == 0 {
					baseline = string(raw)
					continue
				}
				assert.Equal(t, baseline, string(raw), "roundtrip changed at run %d", i+1)
			}
		})
	}
}

func TestAnalyzeYarnDep_DedupAcrossDependenciesAndDevDependencies(t *testing.T) {
	lockData, e := yarnLockFixtures.ReadFile("testdata/fixtures/401")
	assert.NoError(t, e)

	dir := t.TempDir()
	e = os.WriteFile(filepath.Join(dir, "yarn.lock"), lockData, 0o600)
	assert.NoError(t, e)

	pkg := map[string]any{
		"name":    "ut-yarn-dedup",
		"version": "1.0.0",
		"dependencies": map[string]string{
			"chalk": "^2.4.1",
		},
		"devDependencies": map[string]string{
			"chalk": "^2.4.1",
		},
	}
	pkgData, e := json.Marshal(pkg)
	assert.NoError(t, e)
	e = os.WriteFile(filepath.Join(dir, "package.json"), pkgData, 0o600)
	assert.NoError(t, e)

	deps, e := analyzeYarnDep(context.Background(), dir)
	assert.NoError(t, e)

	count := 0
	for _, dep := range deps {
		if dep.Name == "chalk" && dep.Version == "2.4.2" {
			count++
		}
	}
	assert.Equal(t, 1, count, "chalk should be deduplicated across dependencies and devDependencies")
}

func TestAnalyzeYarnDep_MarksOnlyDevelopmentReachablePackages(t *testing.T) {
	testCases := []struct {
		name     string
		lockfile string
	}{
		{
			name: "classic",
			lockfile: `prod@^1.0.0:
  version "1.0.0"
  dependencies:
    chain-1 "^1.0.0"

chain-1@^1.0.0:
  version "1.0.0"
  dependencies:
    chain-2 "^1.0.0"

chain-2@^1.0.0:
  version "1.0.0"
  dependencies:
    chain-3 "^1.0.0"

chain-3@^1.0.0:
  version "1.0.0"
  dependencies:
    chain-4 "^1.0.0"

chain-4@^1.0.0:
  version "1.0.0"
  dependencies:
    chain-5 "^1.0.0"

chain-5@^1.0.0:
  version "1.0.0"
  dependencies:
    shared "^1.0.0"

dev@^1.0.0:
  version "1.0.0"
  dependencies:
    dev-only "^1.0.0"
    shared "^1.0.0"

shared@^1.0.0:
  version "1.0.0"

dev-only@^1.0.0:
  version "1.0.0"
`,
		},
		{
			name: "berry",
			lockfile: `__metadata:
  version: 6
  cacheKey: 8

"prod@npm:^1.0.0":
  version: 1.0.0
  dependencies:
    shared: ^1.0.0

"dev@npm:^1.0.0":
  version: 1.0.0
  dependencies:
    dev-only: ^1.0.0
    shared: ^1.0.0

"shared@npm:^1.0.0":
  version: 1.0.0

"dev-only@npm:^1.0.0":
  version: 1.0.0
`,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			assert.NoError(t, os.WriteFile(filepath.Join(dir, "yarn.lock"), []byte(tc.lockfile), 0o600))
			manifest := map[string]any{
				"dependencies":    map[string]string{"prod": "^1.0.0"},
				"devDependencies": map[string]string{"dev": "^1.0.0"},
			}
			manifestData, err := json.Marshal(manifest)
			assert.NoError(t, err)
			assert.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"), manifestData, 0o600))

			dependencies, err := analyzeYarnDep(context.Background(), dir)
			assert.NoError(t, err)
			assertDevOnlyStatus(t, dependencies, "prod", false)
			assertDevOnlyStatus(t, dependencies, "shared", false)
			assertDevOnlyStatus(t, dependencies, "dev", true)
			assertDevOnlyStatus(t, dependencies, "dev-only", true)
		})
	}
}

func TestYarnFallbackKeepsProductionDeclarationWhenAlsoDevDeclared(t *testing.T) {
	dir := t.TempDir()
	manifest := map[string]any{
		"dependencies": map[string]string{
			"shared": "^1.0.0",
		},
		"devDependencies": map[string]string{
			"shared":   "^2.0.0",
			"dev-tool": "^3.0.0",
		},
	}
	manifestData, err := json.Marshal(manifest)
	assert.NoError(t, err)
	assert.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"), manifestData, 0o600))

	dependencies, err := yarnFallback(dir)
	assert.NoError(t, err)
	assert.Len(t, dependencies, 2)
	assertDevOnlyStatus(t, dependencies, "shared", false)
	assertDevOnlyStatus(t, dependencies, "dev-tool", true)
	if shared := findDepByName(dependencies, "shared"); assert.NotNil(t, shared) {
		assert.Equal(t, "^1.0.0", shared.Version, "production declaration should win when lockfile is unavailable")
	}
}

func assertDevOnlyStatus(t *testing.T, dependencies []Dep, name string, want bool) {
	t.Helper()
	count := 0
	var visit func([]Dep)
	visit = func(items []Dep) {
		for i := range items {
			if items[i].Name == name {
				count++
				assert.Equal(t, want, items[i].DevOnly, "dependency %q dev-only status", name)
			}
			visit(items[i].Children)
		}
	}
	visit(dependencies)
	assert.NotZero(t, count, "dependency %q was not resolved", name)
}

func findDepByName(deps []Dep, name string) *Dep {
	for i := range deps {
		if deps[i].Name == name {
			return &deps[i]
		}
	}
	return nil
}

func depNames(deps []Dep) []string {
	var r []string
	for _, dep := range deps {
		r = append(r, dep.Name)
	}
	return r
}

func normalizeDeps(deps []Dep) []Dep {
	out := make([]Dep, len(deps))
	for i := range deps {
		out[i] = Dep{
			Name:    deps[i].Name,
			Version: deps[i].Version,
		}
		out[i].Children = normalizeDeps(deps[i].Children)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name == out[j].Name {
			return out[i].Version < out[j].Version
		}
		return out[i].Name < out[j].Name
	})
	return out
}
