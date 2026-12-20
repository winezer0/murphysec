package inspector

import (
	"context"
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
