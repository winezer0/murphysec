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
