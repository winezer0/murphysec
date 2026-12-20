package scan

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/module/npm"
)

func TestFilterModulesForSBOM_ExcludeDevOnlyUsesExplicitClassification(t *testing.T) {

	modules := []model.Module{{Dependencies: []model.DependencyItem{
		{
			Component: model.Component{CompName: "production-online-state-false"},
			IsOnline:  model.IsOnlineFalse(),
		},
		{
			Component: model.Component{CompName: "production-root"},
			Dependencies: []model.DependencyItem{
				{Component: model.Component{CompName: "production-transitive"}},
				{Component: model.Component{CompName: "dev-transitive"}, DevOnly: true},
			},
		},
		{
			Component: model.Component{CompName: "development-root"},
			DevOnly:   true,
		},
	}}}

	(outputFilters{excludeDevDeps: true}).apply(modules)
	dependencies := modules[0].Dependencies
	if len(dependencies) != 2 {
		t.Fatalf("filtered roots = %d, want 2", len(dependencies))
	}
	if dependencies[0].CompName != "production-online-state-false" {
		t.Fatalf("first dependency = %q, want production dependency retained regardless of IsOnline", dependencies[0].CompName)
	}
	if dependencies[1].CompName != "production-root" {
		t.Fatalf("second dependency = %q, want production-root", dependencies[1].CompName)
	}
	if len(dependencies[1].Dependencies) != 1 || dependencies[1].Dependencies[0].CompName != "production-transitive" {
		t.Fatalf("filtered production children = %#v, want only production-transitive", dependencies[1].Dependencies)
	}
}

func TestNpmLockfileDevDependenciesAreExcludedFromSBOM(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"package.json":      `{"name":"fixture","version":"1.0.0","dependencies":{"runtime":"1.0.0"},"devDependencies":{"dev-tool":"1.0.0"}}`,
		"package-lock.json": `{"name":"fixture","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"fixture","version":"1.0.0","dependencies":{"runtime":"1.0.0"},"devDependencies":{"dev-tool":"1.0.0"}},"node_modules/runtime":{"version":"1.0.0","dependencies":{"shared":"1.0.0"}},"node_modules/shared":{"version":"1.0.0"},"node_modules/dev-tool":{"version":"1.0.0","dev":true,"dependencies":{"dev-transitive":"1.0.0","shared":"1.0.0"}},"node_modules/dev-transitive":{"version":"1.0.0","dev":true}}}`,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}

	task := &model.ScanTask{ProjectPath: dir}
	ctx := model.WithInspectionTask(context.Background(), task.BuildInspectionTask(dir))
	ctx = context.WithValue(ctx, model.BasePathKey, filepath.Join(filepath.Dir(dir), "base"))
	modules, err := npm.ScanNpmProject(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(modules) != 1 {
		t.Fatalf("modules=%d, want 1", len(modules))
	}

	(outputFilters{excludeDevDeps: true}).apply(modules)

	dependencies := modules[0].Dependencies
	if len(dependencies) != 1 {
		t.Fatalf("filtered root dependencies = %d, want runtime", len(dependencies))
	}
	if dependencies[0].CompName != "runtime" {
		t.Fatalf("filtered root dependency = %s, want runtime", dependencies[0].CompName)
	}
	if len(dependencies[0].Dependencies) != 1 || dependencies[0].Dependencies[0].CompName != "shared" {
		t.Fatalf("production transitive dependencies = %#v, want shared", dependencies[0].Dependencies)
	}
}

func TestOutputFilterCombinations(t *testing.T) {
	for _, tc := range []struct {
		name            string
		filters         outputFilters
		roots, children int
	}{
		{"all", outputFilters{}, 2, 1},
		{"production", outputFilters{excludeDevDeps: true}, 1, 1},
		{"direct", outputFilters{directOnlyDeps: true}, 2, 0},
		{"production-direct", outputFilters{excludeDevDeps: true, directOnlyDeps: true}, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			modules := []model.Module{{Dependencies: []model.DependencyItem{
				{Component: model.Component{CompName: "runtime"}, DependencyRelation: model.DependencyRelationDirect, Dependencies: []model.DependencyItem{{Component: model.Component{CompName: "transitive"}, DependencyRelation: model.DependencyRelationTransitive}}},
				{Component: model.Component{CompName: "dev"}, DependencyRelation: model.DependencyRelationDirect, DevOnly: true},
			}}}
			tc.filters.apply(modules)
			if len(modules[0].Dependencies) != tc.roots || len(modules[0].Dependencies[0].Dependencies) != tc.children {
				t.Fatalf("unexpected projection: %+v", modules)
			}
		})
	}
}
