package maven

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"testing"

	"github.com/winezer0/murphysec/v3/scanerr"
)

func TestMavenCycleAndSharedPathContract(t *testing.T) {
	for _, cycle := range []bool{false, true} {
		t.Run(map[bool]string{false: "diamond", true: "different exclusion contexts"}[cycle], func(t *testing.T) {
			ctx := scanerr.WithCtx(context.Background())
			back := ""
			leftExclusions := `<exclusions><exclusion><groupId>fixture</groupId><artifactId>unrelated-left</artifactId></exclusion></exclusions>`
			if cycle {
				back = fixtureDependency("left", "1", `<exclusions><exclusion><groupId>fixture</groupId><artifactId>unrelated</artifactId></exclusion></exclusions>`)
				leftExclusions = ""
			}
			resolver := mediationResolver(t, ctx, `<dependencies>`+fixtureDependency("left", "1", "")+fixtureDependency("right", "1", "")+`</dependencies>`,
				fixturePom("left", "1", `<dependencies>`+fixtureDependency("shared", "1", leftExclusions)+`</dependencies>`),
				fixturePom("right", "1", `<dependencies>`+fixtureDependency("shared", "1", "")+`</dependencies>`),
				fixturePom("shared", "1", `<dependencies>`+back+fixtureDependency("leaf", "1", "")+`</dependencies>`), fixturePom("leaf", "1", ""))
			tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
			want := []string{"left->shared", "right->shared", "root->left", "root->right", "shared->leaf"}
			if got := cycleTestEdges(*tree); !reflect.DeepEqual(got, want) {
				t.Fatalf("edges = %v, want %v", got, want)
			}
			found := false
			for _, warning := range scanerr.GetAll(ctx) {
				found = found || warning.Kind == scanerr.KindMavenDependencyCycle
			}
			if found != cycle {
				t.Fatalf("cycle diagnostic = %v, want %v; warnings=%+v", found, cycle, scanerr.GetAll(ctx))
			}
		})
	}
}

func TestClassifiedDescriptorSelfReferenceKeepsOtherDependencies(t *testing.T) {
	ctx := scanerr.WithCtx(context.Background())
	variant := fixtureDependency("graphics", "1", `<classifier>win</classifier>`)
	resolver := mediationResolver(t, ctx, `<dependencies>`+fixtureDependency("graphics", "1", "")+`</dependencies>`,
		fixturePom("graphics", "1", `<dependencies>`+variant+fixtureDependency("leaf", "1", "")+`</dependencies>`), fixturePom("leaf", "1", ""))
	tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	edges := cycleTestEdges(*tree)
	for _, edge := range []string{"root->graphics", "graphics->graphics:win", "graphics->leaf", "graphics:win->leaf"} {
		if !containsCycleTestEdge(edges, edge) {
			t.Fatalf("required edge lost: %s; got %v", edge, edges)
		}
	}
	if containsCycleTestEdge(edges, "graphics:win->graphics:win") {
		t.Fatal("descriptor self reference retained")
	}
	for _, warning := range scanerr.GetAll(ctx) {
		if warning.Kind == scanerr.KindMavenDependencyCycle {
			t.Fatalf("shared descriptor reported as incomplete: %+v", warning)
		}
	}
}

func TestClassifiedDescriptorBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, classifier, version, children string
		wantEdges                           []string
	}{
		{"direct classified", "win", "1", fixtureDependency("native", "1", `<classifier>win</classifier>`), []string{"root->native:win", "native:win->leaf"}},
		{"different classifiers", "win", "1", fixtureDependency("native", "1", `<classifier>linux</classifier>`), []string{"root->native:win", "native:win->native:linux", "native:linux->leaf"}},
		{"different version mediated", "win", "1", fixtureDependency("native", "2", `<classifier>win</classifier>`), []string{"root->native:win", "native:win->leaf"}},
		{"unresolved classifier", "${unknown}", "1", "", []string{"root->native:${unknown}"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := scanerr.WithCtx(context.Background())
			resolver := mediationResolver(t, ctx, `<dependencies>`+fixtureDependency("native", tc.version, `<classifier>`+tc.classifier+`</classifier>`)+`</dependencies>`,
				fixturePom("native", "1", `<dependencies>`+tc.children+fixtureDependency("leaf", "1", "")+`</dependencies>`), fixturePom("leaf", "1", ""))
			tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
			edges := cycleTestEdges(*tree)
			for _, edge := range tc.wantEdges {
				if !containsCycleTestEdge(edges, edge) {
					t.Fatalf("required edge lost: %s; got %v", edge, edges)
				}
			}
		})
	}
}

func TestMavenNettyClassifierCyclesKeepEveryArtifact(t *testing.T) {
	ctx := scanerr.WithCtx(context.Background())
	dep := func(classifier string) string {
		return `<dependency><groupId>io.netty</groupId><artifactId>netty-tcnative-boringssl-static</artifactId><version>2.0.75.Final</version><classifier>` + classifier + `</classifier></dependency>`
	}
	classifiers := []string{"linux-aarch_64", "linux-x86_64", "osx-aarch_64", "osx-x86_64", "windows-x86_64"}
	children := ""
	for _, classifier := range classifiers {
		children += dep(classifier)
	}
	resolver := mediationResolver(t, ctx, `<dependencies>`+dep("")+`</dependencies>`, `<groupId>io.netty</groupId><artifactId>netty-tcnative-boringssl-static</artifactId><version>2.0.75.Final</version><dependencies>`+children+`</dependencies>`)
	tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	edges := cycleTestEdges(*tree)
	if len(edges) != 16 {
		t.Fatalf("edges = %v; want root, five variant references and ten acyclic variant edges", edges)
	}
	for i, left := range classifiers {
		for _, right := range classifiers[:i+1] {
			bad := "netty-tcnative-boringssl-static:" + left + "->netty-tcnative-boringssl-static:" + right
			if containsCycleTestEdge(edges, bad) {
				t.Fatalf("back/self edge retained: %s", bad)
			}
		}
	}
	for _, classifier := range classifiers {
		want := "netty-tcnative-boringssl-static->netty-tcnative-boringssl-static:" + classifier
		if !containsCycleTestEdge(edges, want) {
			t.Fatalf("classifier artifact lost: %s", classifier)
		}
	}
}

func TestMavenSupersededCycleDiagnosticIsNotRetained(t *testing.T) {
	ctx := scanerr.WithCtx(context.Background())
	resolver := mediationResolver(t, ctx, `<dependencies>`+fixtureDependency("target", "1", "")+fixtureDependency("right", "1", "")+`</dependencies>`,
		fixturePom("target", "1", `<dependencies>`+fixtureDependency("target", "1", "")+`</dependencies>`),
		fixturePom("target", "2", `<dependencies>`+fixtureDependency("leaf", "1", "")+`</dependencies>`),
		fixturePom("right", "1", `<dependencies>`+fixtureDependency("target", "[2]", "")+`</dependencies>`), fixturePom("leaf", "1", ""))
	tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	if tree.Children[0].Version != "2" || len(tree.Children[0].Children) != 1 || tree.Children[0].Children[0].ArtifactId != "leaf" {
		t.Fatalf("selected graph = %+v", tree)
	}
	for _, warning := range scanerr.GetAll(ctx) {
		if warning.Kind == scanerr.KindMavenDependencyCycle {
			t.Fatalf("discarded graph left a stale diagnostic: %+v", warning)
		}
	}
}

func TestMavenCycleGuardDoesNotMixExcludedTestAndProductionPaths(t *testing.T) {
	ctx := scanerr.WithCtx(context.Background())
	exclude := func(name string) string {
		return `<exclusions><exclusion><groupId>fixture</groupId><artifactId>` + name + `</artifactId></exclusion></exclusions>`
	}
	resolver := mediationResolver(t, ctx, `<dependencies>`+fixtureDependency("left", "1", `<scope>test</scope>`+exclude("left"))+fixtureDependency("right", "1", exclude("right"))+`</dependencies>`,
		fixturePom("left", "1", `<dependencies>`+fixtureDependency("right", "1", "")+`</dependencies>`),
		fixturePom("right", "1", `<dependencies>`+fixtureDependency("left", "1", "")+`</dependencies>`))
	tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	production := tree.Children[1]
	if production.Scope != scopeCompile || len(tree.Children) != 2 || tree.Children[0].Scope != scopeTest {
		t.Fatalf("effective direct scopes or source declarations lost: %+v", tree)
	}
	if len(production.Children) != 0 || len(tree.Children[0].Children) != 1 || tree.Children[0].Children[0].ArtifactId != "right" {
		t.Fatalf("omitted cross-branch references restored an effective graph cycle: %+v", tree)
	}
	for _, warning := range scanerr.GetAll(ctx) {
		if warning.Kind == scanerr.KindMavenDependencyCycle {
			t.Fatalf("exclusions already break both path cycles: %+v", warning)
		}
	}
}

func cycleTestEdges(tree Dependency) []string {
	key := func(dep Dependency) string {
		if dep.Classifier != "" {
			return dep.ArtifactId + ":" + dep.Classifier
		}
		return dep.ArtifactId
	}
	set := map[string]bool{}
	var visit func(Dependency)
	visit = func(node Dependency) {
		for _, child := range node.Children {
			set[fmt.Sprintf("%s->%s", key(node), key(child))] = true
			visit(child)
		}
	}
	visit(tree)
	var edges []string
	for edge := range set {
		edges = append(edges, edge)
	}
	sort.Strings(edges)
	return edges
}

func containsCycleTestEdge(edges []string, wanted string) bool {
	for _, edge := range edges {
		if edge == wanted {
			return true
		}
	}
	return false
}
