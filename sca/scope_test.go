package sca

import (
	"reflect"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/scanerr"
)

func TestForScopeProjectsFactsAndOwnedWarnings(t *testing.T) {
	for _, test := range []struct {
		name  string
		scope Scope
		ids   []string
	}{
		{"all", Scope{}, []string{"prod", "dev", "nested", "indirect"}},
		{"production", Scope{ExcludeDev: true}, []string{"prod", "indirect"}},
		{"direct production", Scope{ExcludeDev: true, DirectOnly: true}, []string{"prod"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			prod := model.DependencyItem{DiagnosticID: "prod", Component: model.Component{CompName: "same"}, DependencyRelation: model.DependencyRelationDirect}
			dev := model.DependencyItem{DiagnosticID: "dev", Component: model.Component{CompName: "same"}, DevOnly: true, DependencyRelation: model.DependencyRelationDirect,
				Dependencies: []model.DependencyItem{{DiagnosticID: "nested", DependencyRelation: model.DependencyRelationDirect}}}
			indirect := model.DependencyItem{DiagnosticID: "indirect", DependencyRelation: model.DependencyRelationTransitive}
			warnings := []scanerr.Param{}
			for _, id := range []string{"prod", "dev", "nested", "indirect", "unknown", ""} {
				warnings = append(warnings, scanerr.Param{DependencyID: id, Kind: "test", Content: "same"})
			}
			original := &Result{Modules: []model.Module{{Dependencies: []model.DependencyItem{prod, dev, indirect}}}, Warnings: warnings, Task: &model.ScanTask{Build: model.BuildOff, AutoBuildCount: 4}}
			got := original.ForScope(test.scope)
			var ids []string
			for _, warning := range got.Warnings {
				ids = append(ids, warning.DependencyID)
			}
			want := append(append([]string{}, test.ids...), "unknown", "")
			if !reflect.DeepEqual(ids, want) {
				t.Fatalf("warnings=%v want=%v", ids, want)
			}
			if len(original.Modules[0].Dependencies) != 3 || !reflect.DeepEqual(original.Warnings, warnings) {
				t.Fatal("original evidence mutated")
			}
			if got.Task.Build != model.BuildOff || got.Task.AutoBuildCount != 4 {
				t.Fatal("task evidence lost")
			}
			got.Modules[0].Dependencies[0].CompName = "changed"
			if original.Modules[0].Dependencies[0].CompName != "same" {
				t.Fatal("projection aliases dependency nodes")
			}
		})
	}
}
