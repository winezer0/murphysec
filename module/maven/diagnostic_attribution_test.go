package maven

import (
	"context"
	"testing"

	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/scago/inventory"
)

func TestSelectedModelDiagnosticsSurviveCacheAndMediation(t *testing.T) {
	ctx := scanerr.WithCtx(WithTargetEnvironment(context.Background(), inventory.MavenEnvironment{}))
	profile := `<profiles><profile><id>jdk</id><activation><jdk>25</jdk></activation></profile></profiles>`
	resolver := mediationResolver(t, ctx, `<dependencies>`+fixtureDependency("tests", "1", `<scope>test</scope>`)+fixtureDependency("production", "1", "")+`</dependencies>`,
		fixturePom("tests", "1", `<dependencies>`+fixtureDependency("shared", "1", "")+`</dependencies>`),
		fixturePom("production", "1", `<dependencies>`+fixtureDependency("shared", "1", "")+`</dependencies>`),
		fixturePom("shared", "1", profile))
	for pass := 0; pass < 2; pass++ {
		tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
		for _, parent := range tree.Children {
			if len(parent.Children) != 1 || len(parent.Children[0].Diagnostics) != 1 {
				t.Fatalf("cache pass %d lost selected model diagnostics: %+v", pass, parent)
			}
			diagnostic := parent.Children[0].Diagnostics[0]
			if diagnostic.POM != "fixture:shared:1" || diagnostic.Profile != "jdk" || parent.Children[0].Scope != scopeCompile {
				t.Fatalf("shared scope/owner lost: %+v / %+v", parent.Children[0], diagnostic)
			}
		}
	}
}

func TestMetadataFailuresKeepParentAndBOMSubjects(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"parent", `<parent><groupId>missing</groupId><artifactId>parent</artifactId><version>1</version></parent>`},
		{"bom", `<dependencyManagement><dependencies><dependency><groupId>missing</groupId><artifactId>parent</artifactId><version>1</version><type>pom</type><scope>import</scope></dependency></dependencies></dependencyManagement>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := scanerr.WithCtx(context.Background())
			resolver := mediationResolver(t, ctx, tc.body)
			tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
			if len(tree.Diagnostics) == 0 {
				t.Fatal("missing model coverage diagnostic")
			}
			d := tree.Diagnostics[0]
			if d.POM != "missing:parent:1" || d.Code != inventory.MetadataNotFound {
				t.Fatalf("missing typed owner: %+v", d)
			}
		})
	}
}
