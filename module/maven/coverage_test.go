package maven

import (
	"context"
	"strings"
	"testing"

	"github.com/winezer0/murphysec/v3/scanerr"
)

func TestMissingRemotePomRetainsDependencyAndReportsCoverage(t *testing.T) {
	ctx := scanerr.WithCtx(context.Background())
	resolver := NewPomResolver(ctx, nil)
	project, err := parsePom(strings.NewReader(`<project><modelVersion>4.0.0</modelVersion><groupId>example</groupId><artifactId>root</artifactId><version>1</version><dependencies><dependency><groupId>example</groupId><artifactId>missing</artifactId><version>2</version></dependency></dependencies></project>`))
	if err != nil {
		t.Fatal(err)
	}
	resolver.addPom(&UnresolvedPom{Project: project})
	tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "example", ArtifactId: "root", Version: "1"})
	if len(tree.Children) != 1 || tree.Children[0].ArtifactId != "missing" || tree.Children[0].Version != "2" {
		t.Fatalf("known dependency lost: %#v", tree)
	}
	warnings := scanerr.GetAll(ctx)
	if len(warnings) != 1 || warnings[0].Kind != scanerr.KindInspectorFailed || warnings[0].Content != "Maven POM metadata unavailable: example:missing:2" {
		t.Fatalf("coverage warning=%#v", warnings)
	}
}
