package python

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/module/python/resolver"
	"github.com/winezer0/murphysec/v3/scanerr"
	"go.uber.org/zap"
)

func TestCollectDepsInfoRetainsVersionsFromNestedRequirements(t *testing.T) {
	root := t.TempDir()
	manifests := map[string]string{
		"requirements.txt":                 "aiohttp==3.14.4\n",
		"base/apis/imgen/requirements.txt": "aiohttp>=3.8.0\n",
		"base/apis/vgen/requirements.txt":  "aiohttp>=3.8.0\n",
	}
	for name, contents := range manifests {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}

	scanTask := &model.ScanTask{ProjectPath: root, Build: model.BuildOff}
	ctx := logctx.With(context.Background(), zap.NewNop())
	ctx = model.WithInspectionTask(ctx, scanTask.BuildInspectionTask(root))
	got, err := collectDepsInfo(ctx, root, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []pythonDependency{{name: "aiohttp", declaration: ">=3.8.0"}, {name: "aiohttp", version: "3.14.4", declaration: "==3.14.4"}}
	if !reflect.DeepEqual(pythonIdentities(got), want) {
		t.Fatalf("collected components = %#v, want %#v", got, want)
	}
	if hasConflictingVersions(got) {
		t.Fatal("an unresolved declaration was mistaken for a conflicting concrete version")
	}
}

func TestCollectDepsInfoDoesNotProbeHostPipInNoBuildMode(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "requirements.txt"), []byte("requests==2.32.0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.py"), []byte("import flask\n"), 0600); err != nil {
		t.Fatal(err)
	}
	scanTask := &model.ScanTask{ProjectPath: root, Build: model.BuildOff}
	ctx := logctx.With(context.Background(), zap.NewNop())
	ctx = model.WithInspectionTask(ctx, scanTask.BuildInspectionTask(root))
	called := false
	lookup := func(context.Context) (map[string]string, error) {
		called = true
		return map[string]string{"flask": "3.0.0"}, nil
	}

	components, err := collectDepsInfo(ctx, root, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("host pip version lookup was called in no-build mode")
	}
	if !reflect.DeepEqual(pythonIdentities(components), []pythonDependency{{name: "flask"}, {name: "requests", version: "2.32.0", declaration: "==2.32.0"}}) {
		t.Fatalf("components = %#v, want unresolved flask and declared requests", components)
	}
}

func TestInspectProjectFallsBackWhenPythonUnavailable(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "requirements.txt"), []byte("requests==2.32.0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.py"), []byte("import flask\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())

	scanTask := &model.ScanTask{ProjectPath: root}
	ctx := logctx.With(context.Background(), zap.NewNop())
	ctx = scanerr.WithCtx(ctx)
	ctx = model.WithInspectionTask(ctx, scanTask.BuildInspectionTask(root))
	if err := (Inspector{}).InspectProject(ctx); err != nil {
		t.Fatalf("InspectProject() error = %v, want static fallback", err)
	}
	if len(scanTask.Modules) != 1 {
		t.Fatalf("module count = %d, want 1", len(scanTask.Modules))
	}
	versions := make(map[string]string)
	for _, dependency := range scanTask.Modules[0].Dependencies {
		versions[dependency.CompName] = dependency.CompVersion
	}
	if versions["requests"] != "2.32.0" || versions["flask"] != "" {
		t.Fatalf("static fallback dependencies = %#v, want requests 2.32.0 and unresolved flask", versions)
	}
	warnings := scanerr.GetAll(ctx)
	if len(warnings) != 1 || warnings[0].Kind != scanerr.KindPythonResolutionDegraded {
		t.Fatalf("scan warnings = %#v, want Python resolution degradation warning", warnings)
	}
}

func TestHasConflictingVersions(t *testing.T) {
	for _, test := range []struct {
		name       string
		components []pythonDependency
		want       bool
	}{
		{"same version across manifests", []pythonDependency{{name: "aiohttp", version: "3.8.0"}, {name: "aiohttp", version: "3.8.0"}}, false},
		{"different versions", []pythonDependency{{name: "aiohttp", version: "3.8.0"}, {name: "aiohttp", version: "3.14.4"}}, true},
		{"unknown alongside a version", []pythonDependency{{name: "aiohttp"}, {name: "aiohttp", version: "3.8.0"}}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := hasConflictingVersions(test.components); got != test.want {
				t.Fatalf("hasConflictingVersions() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestToModelDependenciesPreservesTreeRelations(t *testing.T) {
	got := toModelDependencies([]resolver.Dependency{{
		Name: "requests", Version: "2.32.0",
		Dependencies: []resolver.Dependency{{Name: "urllib3", Version: "2.2.0"}},
	}})
	if len(got) != 1 || got[0].CompName != "requests" || got[0].CompVersion != "2.32.0" {
		t.Fatalf("direct dependencies = %#v, want requests 2.32.0", got)
	}
	if got[0].DependencyRelation != model.DependencyRelationDirect {
		t.Fatalf("direct relation = %q, want %q", got[0].DependencyRelation, model.DependencyRelationDirect)
	}
	if len(got[0].Dependencies) != 1 || got[0].Dependencies[0].DependencyRelation != model.DependencyRelationTransitive {
		t.Fatalf("transitive dependencies = %#v, want one transitive urllib3", got[0].Dependencies)
	}
}

func pythonIdentities(values []pythonDependency) []pythonDependency {
	result := append([]pythonDependency(nil), values...)
	for i := range result {
		result[i].evidence = nil
	}
	return result
}

func TestPythonEvidenceKeepsDeclarationFileAndImportLine(t *testing.T) {
	root := t.TempDir()
	for file, body := range map[string]string{"requirements.txt": "requests==2.32.0\n", "requirements-dev.txt": "requests>=3.0\n", "main.py": "# import follows\nimport requests\nimport MySQLdb\n"} {
		if err := os.WriteFile(filepath.Join(root, file), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	task := &model.ScanTask{ProjectPath: root, Build: model.BuildOff}
	ctx := model.WithInspectionTask(logctx.With(context.Background(), zap.NewNop()), task.BuildInspectionTask(root))
	values, err := collectDepsInfo(ctx, root, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, dep := range values {
		if len(dep.evidence) == 0 {
			t.Fatalf("no source for %s", dep.name)
		}
		for _, ref := range dep.evidence {
			if ref.Kind == "source_import" {
				wantLine := 2
				if dep.name == "MySQLdb" {
					wantLine = 3
				}
				if ref.OriginalName != dep.name || ref.Location.Path != "main.py" || ref.Location.Line == nil || *ref.Location.Line != wantLine || ref.Location.LineBase != 1 || ref.VersionReason != "not_declared" {
					t.Fatalf("import evidence=%+v", ref)
				}
			} else if dep.version != "" && ref.Location.Path != "requirements.txt" {
				t.Fatalf("exact version attributed to unrelated manifest: %+v", ref)
			} else if dep.declaration == ">=3.0" && ref.Location.Path != "requirements-dev.txt" {
				t.Fatalf("range attributed to wrong file: %+v", ref)
			}
		}
	}
}

func TestOriginalPythonImportPreservesModuleSpelling(t *testing.T) {
	for _, tc := range []struct{ line, name, want string }{
		{"import requests.sessions", "requests", "requests.sessions"},
		{"from MySQLdb.connections import Connection", "MySQLdb", "MySQLdb.connections"},
		{"import requests.sessions, redis.client", "redis", "redis.client"},
	} {
		if got := originalPythonImport(tc.line, tc.name); got != tc.want {
			t.Fatalf("original import=%q want=%q", got, tc.want)
		}
	}
}

func TestPythonUnresolvedDeclarationsHaveStableOrder(t *testing.T) {
	root := t.TempDir()
	for name, body := range map[string]string{"requirements-a.txt": "demo>=2\n", "requirements-b.txt": "demo>=1\n"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	task := &model.ScanTask{ProjectPath: root, Build: model.BuildOff}
	ctx := model.WithInspectionTask(logctx.With(context.Background(), zap.NewNop()), task.BuildInspectionTask(root))
	for i := 0; i < 10; i++ {
		values, err := collectDepsInfo(ctx, root, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(values) != 2 || values[0].declaration != ">=1" || values[1].declaration != ">=2" {
			t.Fatalf("unstable unresolved declarations: %+v", values)
		}
	}
}
