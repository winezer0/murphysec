package scan

import (
	"testing"

	"github.com/winezer0/murphysec/v3/model"
)

func TestFilterModulesForSBOM_ExcludeDevOnlyUsesExplicitClassification(t *testing.T) {
	previousExcludeDevDeps := excludeDevDeps
	previousDirectOnlyDeps := directOnlyDeps
	excludeDevDeps = true
	directOnlyDeps = false
	defer func() {
		excludeDevDeps = previousExcludeDevDeps
		directOnlyDeps = previousDirectOnlyDeps
	}()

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

	filterModulesForSBOM(modules)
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
