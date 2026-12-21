package inspector

import (
	"context"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/scanerr"
)

func TestFactsDistinguishesProjectRootAndUnresolvedDependency(t *testing.T) {
	ctx := scanerr.WithCtx(context.Background())
	leaf := model.DependencyItem{Component: model.Component{CompName: "leaf", CompVersion: "^2"}}
	project := model.DependencyItem{Component: model.Component{CompName: "app", EcoRepo: model.EcoRepo{Ecosystem: "go"}}, Dependencies: []model.DependencyItem{leaf}}
	task := &model.ScanTask{Modules: []model.Module{{ModuleName: "app", PackageManager: "gomod", Dependencies: []model.DependencyItem{project}}}}
	if err := normalizeFacts(ctx, task); err != nil {
		t.Fatal(err)
	}
	got := task.Modules[0].Dependencies[0]
	if got.VersionSource != "" || len(scanerr.GetAll(ctx)) != 1 {
		t.Fatal("project root produced an unresolved dependency diagnostic")
	}
	child := got.Dependencies[0]
	if child.CompVersion != "" || child.DeclaredVersion != "^2" || child.VersionSource != model.VersionSourceUnresolved {
		t.Fatalf("dependency declaration lost: %#v", child)
	}
}

func TestFactsVersionEvidence(t *testing.T) {
	for _, test := range []struct {
		name, actual, declared, source string
		warned                         bool
	}{
		{"fixed declaration", "", "2.6.14", "declared_exact", false},
		{"range declaration", "", "^2.6.14", "unresolved", true},
		{"missing", "", "", "unresolved", true},
		{"installed", "2.6.14", "^2.6.0", "actual", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := scanerr.WithCtx(context.Background())
			task := &model.ScanTask{Modules: []model.Module{{Dependencies: []model.DependencyItem{{Component: model.Component{CompName: "vue", CompVersion: test.actual, DeclaredVersion: test.declared, EcoRepo: model.EcoRepo{Ecosystem: "npm"}}, DevOnly: true}}}}}
			if err := normalizeFacts(ctx, task); err != nil {
				t.Fatal(err)
			}
			node := task.Modules[0].Dependencies[0]
			if node.CompVersion != test.actual || node.DeclaredVersion != test.declared || node.VersionSource != test.source {
				t.Fatalf("facts=%+v", node)
			}
			warnings := scanerr.GetAll(ctx)
			if (len(warnings) > 0) != test.warned {
				t.Fatalf("warnings=%v", warnings)
			}
			if test.warned && (warnings[0].DependencyID == "" || warnings[0].DependencyID != node.DiagnosticID) {
				t.Fatal("diagnostic lost owner")
			}
		})
	}
}
