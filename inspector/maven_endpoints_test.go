package inspector

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/scanerr"
)

func TestMavenAuditEndpointsPreserveDeclarationAndArtifactIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, declaration, source string
		versions, want            []string
	}{
		{"closed lower open upper", "[1,3)", "published_endpoint", []string{"0", "1", "2", "3"}, []string{"1", "2"}},
		{"hard exact", "[2]", "declared_exact", nil, []string{"2"}},
		{"union", "(,1],[3,)", "published_endpoint", []string{"1", "2", "3", "4"}, []string{"1", "4"}},
		{"empty release catalog stays unresolved", "(1,3)", "unresolved", nil, []string{""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := scanerr.WithCtx(context.Background())
			dep := model.DependencyItem{
				Component:  model.Component{CompName: "fixture:native", CompVersion: tc.declaration, DeclaredVersion: tc.declaration, MavenType: "jar", MavenClassifier: "linux-x86_64", EcoRepo: model.EcoRepo{Ecosystem: "maven"}},
				MavenScope: "runtime", MavenDeclaredScope: "runtime", MavenOptional: true, DependencyRelation: model.DependencyRelationTransitive,
			}
			got := expandDependencies(ctx, []model.DependencyItem{dep}, endpointCatalog{tc.versions}, 0)
			if len(got) != len(tc.want) {
				t.Fatalf("audit candidates = %+v, want versions %v", got, tc.want)
			}
			for i, item := range got {
				if item.CompVersion != tc.want[i] || item.VersionSource != tc.source || item.DeclaredVersion != tc.declaration || item.CompName != dep.CompName || item.MavenType != dep.MavenType || item.MavenClassifier != dep.MavenClassifier || item.MavenScope != dep.MavenScope || item.MavenDeclaredScope != dep.MavenDeclaredScope || item.MavenOptional != dep.MavenOptional || item.DependencyRelation != dep.DependencyRelation || len(item.Dependencies) != 0 {
					t.Fatalf("candidate lost Maven identity/provenance: %+v", item)
				}
			}
		})
	}
}

func TestMavenSPDXMergesSelectedArtifactAcrossDeclarations(t *testing.T) {
	one := model.DependencyItem{Component: model.Component{CompName: "fixture:target", CompVersion: "2", DeclaredVersion: "[2]", VersionSource: model.VersionSourceResolved, EcoRepo: model.EcoRepo{Ecosystem: "maven"}}}
	two := one
	two.DeclaredVersion = "1"
	task := &model.ScanTask{Modules: []model.Module{{Dependencies: []model.DependencyItem{one, two}}}}
	var document struct {
		Packages []json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(BuildSpdx(task), &document); err != nil {
		t.Fatal(err)
	}
	if len(document.Packages) != 1 {
		t.Fatalf("declaration evidence duplicated the selected artifact: %s", BuildSpdx(task))
	}
}

func TestMavenGraphResolutionIsNotReplacedByAuditEndpoints(t *testing.T) {
	for _, tc := range []struct{ source, version string }{
		{model.VersionSourceResolved, "2"},
		{model.VersionSourceUnresolved, ""},
	} {
		t.Run(tc.source, func(t *testing.T) {
			dep := model.DependencyItem{Component: model.Component{CompName: "fixture:target", CompVersion: tc.version, DeclaredVersion: "[1,4)", VersionSource: tc.source, EcoRepo: model.EcoRepo{Ecosystem: "maven"}}}
			if tc.version != "" {
				dep.Dependencies = []model.DependencyItem{{Component: model.Component{CompName: "fixture:selected-leaf", CompVersion: "1", EcoRepo: dep.EcoRepo}}}
			}
			got := expandDependencies(scanerr.WithCtx(context.Background()), []model.DependencyItem{dep}, endpointCatalog{[]string{"1", "3"}}, 0)
			if len(got) != 1 || got[0].CompVersion != tc.version || got[0].VersionSource != tc.source || got[0].DeclaredVersion != dep.DeclaredVersion || len(got[0].Dependencies) != len(dep.Dependencies) {
				t.Fatalf("endpoint audit replaced graph evidence: %+v", got)
			}
		})
	}
}
