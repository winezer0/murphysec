package maven

import (
	"context"
	"github.com/winezer0/murphysec/v3/scanerr"
	"testing"
)

func TestCycleGuardKeepsRealCyclesAndModuleIsolation(t *testing.T) {
	for _, classified := range []bool{false, true} {
		name, extra := "plain self", ""
		if classified {
			name, extra = "classified ancestor", `<classifier>win</classifier>`
		}
		t.Run(name, func(t *testing.T) {
			ctx := scanerr.WithCtx(context.Background())
			back := fixtureDependency("native", "1", extra)
			native := back
			if classified {
				native = fixtureDependency("middle", "1", "")
			}
			resolver := mediationResolver(t, ctx, `<dependencies>`+fixtureDependency("native", "1", extra)+`</dependencies>`,
				fixturePom("native", "1", `<dependencies>`+native+fixtureDependency("leaf", "1", "")+`</dependencies>`),
				fixturePom("middle", "1", `<dependencies>`+back+`</dependencies>`), fixturePom("leaf", "1", ""))
			tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
			edges := cycleTestEdges(*tree)
			leaf := "native->leaf"
			if classified {
				leaf = "native:win->leaf"
			}
			if !containsCycleTestEdge(edges, leaf) {
				t.Fatalf("leaf lost: %v", edges)
			}
			found := false
			for _, warning := range scanerr.GetAll(ctx) {
				found = found || warning.Kind == scanerr.KindMavenDependencyCycle
			}
			if !found {
				t.Fatalf("real cycle no longer reported: %v", edges)
			}
		})
	}
	t.Run("independent module roots", func(t *testing.T) {
		ctx := scanerr.WithCtx(context.Background())
		resolver := mediationResolver(t, ctx, "", fixturePom("module-a", "1", `<dependencies>`+fixtureDependency("native", "1", `<classifier>win</classifier>`)+`</dependencies>`),
			fixturePom("module-b", "1", `<dependencies>`+fixtureDependency("native", "2", `<classifier>win</classifier>`)+`</dependencies>`),
			fixturePom("native", "1", `<dependencies>`+fixtureDependency("leaf", "1", "")+`</dependencies>`),
			fixturePom("native", "2", `<dependencies>`+fixtureDependency("leaf", "2", "")+`</dependencies>`), fixturePom("leaf", "1", ""), fixturePom("leaf", "2", ""))
		for _, module := range []struct{ name, version string }{{"module-a", "1"}, {"module-b", "2"}, {"module-a", "1"}} {
			tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: module.name, Version: "1"})
			if len(tree.Children) != 1 || tree.Children[0].Version != module.version || len(tree.Children[0].Children) != 1 || tree.Children[0].Children[0].Version != module.version {
				t.Fatalf("module %s borrowed another module's resolution: %+v", module.name, tree)
			}
		}
	})
}
