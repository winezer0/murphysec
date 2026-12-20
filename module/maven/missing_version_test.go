package maven

import (
	"context"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/scanerr"
)

func TestMavenMissingVersionPreservesQualifiedDependency(t *testing.T) {
	ctx := scanerr.WithCtx(context.Background())
	root := `<dependencies><dependency><groupId>fixture</groupId><artifactId>target</artifactId><type>test-jar</type><classifier>linux-x86_64</classifier></dependency></dependencies>`
	resolver := mediationResolver(t, ctx, root)
	tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	if len(tree.Children) != 1 {
		t.Fatalf("known dependency disappeared: %+v", tree)
	}
	dep := tree.Children[0]
	if dep.Name() != "fixture:target" || dep.Version != "" || dep.Type != "test-jar" || dep.Classifier != "linux-x86_64" || dep.VersionSource != model.VersionSourceUnresolved || len(dep.Children) != 0 {
		t.Fatalf("unresolved identity or graph invented: %+v", dep)
	}
	warnings := scanerr.GetAll(ctx)
	if len(warnings) != 1 || warnings[0].Kind != scanerr.KindMavenVersionResolution {
		t.Fatalf("missing version lacks coverage diagnostic: %+v", warnings)
	}
	converted := convDeps(tree.Children)
	if len(converted) != 1 || converted[0].VersionSource != model.VersionSourceUnresolved || converted[0].MavenClassifier != "linux-x86_64" {
		t.Fatalf("conversion dropped unresolved evidence: %+v", converted)
	}
}
