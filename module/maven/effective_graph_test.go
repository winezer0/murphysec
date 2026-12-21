package maven

import (
	"context"
	"strings"
	"testing"

	"github.com/winezer0/murphysec/v3/scanerr"
)

// Expected inventories were checked against Maven 3.9.11. An omitted
// occurrence contributes an incoming reference, never its own descendants.
func TestMavenEffectiveGraphExclusionMediation(t *testing.T) {
	exclude := `<exclusions><exclusion><groupId>fixture</groupId><artifactId>leaf</artifactId></exclusion></exclusions>`
	for _, tc := range []struct {
		name, roots string
		wantLeaf    bool
	}{
		{"direct excluded first", fixtureDependency("shared", "1", exclude) + fixtureDependency("open", "1", ""), false},
		{"direct excluded last", fixtureDependency("open", "1", "") + fixtureDependency("shared", "1", exclude), false},
		{"same depth excluded first", fixtureDependency("restricted", "1", "") + fixtureDependency("open", "1", ""), false},
		{"same depth open first", fixtureDependency("open", "1", "") + fixtureDependency("restricted", "1", ""), true},
		{"test first scope promoted", fixtureDependency("restricted", "1", `<scope>test</scope>`) + fixtureDependency("open", "1", ""), false},
		{"unexcluded control", fixtureDependency("shared", "1", "") + fixtureDependency("open", "1", ""), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := mediationTree(t, `<dependencies>`+tc.roots+`</dependencies>`,
				fixturePom("restricted", "1", `<dependencies>`+fixtureDependency("shared", "1", exclude)+`</dependencies>`),
				fixturePom("open", "1", `<dependencies>`+fixtureDependency("shared", "1", "")+`</dependencies>`),
				fixturePom("shared", "1", `<dependencies>`+fixtureDependency("leaf", "1", "")+`</dependencies>`), fixturePom("leaf", "1", ""))
			found := false
			var visit func(Dependency)
			visit = func(node Dependency) {
				found = found || node.ArtifactId == "leaf"
				for _, child := range node.Children {
					visit(child)
				}
			}
			visit(*tree)
			if found != tc.wantLeaf {
				t.Fatalf("leaf present=%t, want=%t", found, tc.wantLeaf)
			}
		})
	}
}

func TestMavenEffectiveGraphDropsOmittedConstraintsAndDiagnostics(t *testing.T) {
	exclude := `<exclusions><exclusion><groupId>fixture</groupId><artifactId>leaf</artifactId></exclusion><exclusion><groupId>fixture</groupId><artifactId>missing</artifactId></exclusion></exclusions>`
	ctx := scanerr.WithCtx(context.Background())
	resolver := mediationResolver(t, ctx, `<dependencies>`+fixtureDependency("shared", "1", exclude)+fixtureDependency("open", "1", "")+fixtureDependency("leaf", "1", "")+`</dependencies>`,
		fixturePom("open", "1", `<dependencies>`+fixtureDependency("shared", "1", "")+`</dependencies>`),
		fixturePom("shared", "1", `<dependencies>`+fixtureDependency("leaf", "[3]", "")+fixtureDependency("missing", "1", "")+`</dependencies>`),
		fixturePom("leaf", "1", ""), fixturePom("leaf", "3", ""))
	tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	if got := tree.Children[2]; got.ArtifactId != "leaf" || got.Version != "1" {
		t.Fatalf("omitted descendant constrained an independent root: %+v", got)
	}
	for _, warning := range scanerr.GetAll(ctx) {
		if strings.Contains(warning.Content, "missing") {
			t.Fatalf("omitted path produced a metadata diagnostic: %+v", warning)
		}
	}
}

func TestMavenEffectiveGraphSharedProductionDescendantsSurviveFiltering(t *testing.T) {
	tree := mediationTree(t, `<dependencies>`+fixtureDependency("tests", "1", `<scope>test</scope>`)+fixtureDependency("prod", "1", "")+`</dependencies>`,
		fixturePom("tests", "1", `<dependencies>`+fixtureDependency("shared", "1", "")+`</dependencies>`),
		fixturePom("prod", "1", `<dependencies>`+fixtureDependency("shared", "1", "")+`</dependencies>`),
		fixturePom("shared", "1", `<dependencies>`+fixtureDependency("leaf", "1", "")+`</dependencies>`), fixturePom("leaf", "1", ""))
	production := tree.Children[1]
	if len(production.Children) != 1 || len(production.Children[0].Children) != 1 || production.Children[0].Children[0].Scope != scopeCompile {
		t.Fatalf("production descendants lost: %+v", production)
	}
	items := convDeps([]Dependency{production})
	if items[0].DevOnly || items[0].Dependencies[0].DevOnly || items[0].Dependencies[0].Dependencies[0].DevOnly {
		t.Fatal("production descendants marked test-only")
	}
}

func TestMavenEffectiveGraphDirectScopeIsAuthoritative(t *testing.T) {
	tree := mediationTree(t, `<dependencies>`+fixtureDependency("shared", "1", `<scope>test</scope>`)+fixtureDependency("prod", "1", "")+`</dependencies>`,
		fixturePom("prod", "1", `<dependencies>`+fixtureDependency("shared", "1", "")+`</dependencies>`), fixturePom("shared", "1", ""))
	if tree.Children[0].Scope != scopeTest || tree.Children[1].Children[0].Scope != scopeTest {
		t.Fatalf("transitive scope overrode a direct declaration: %+v", tree)
	}
}

func TestMavenEffectiveGraphHardRangeSelectsExpansionOccurrence(t *testing.T) {
	exclude := `<exclusions><exclusion><groupId>fixture</groupId><artifactId>leaf</artifactId></exclusion></exclusions>`
	for _, tc := range []struct {
		name, directVersion, directExtra, transitiveExtra string
		wantLeaf                                          bool
	}{
		{"rejected direct exclusion", "1", exclude, "", true},
		{"selected transitive exclusion", "1", "", exclude, false},
		{"compatible direct range", "[1,2]", exclude, "", false},
		{"rejected direct test scope", "1", exclude + `<scope>test</scope>`, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := mediationTree(t, `<dependencies>`+fixtureDependency("shared", tc.directVersion, tc.directExtra)+fixtureDependency("parent", "1", "")+`</dependencies>`,
				fixturePom("parent", "1", `<dependencies>`+fixtureDependency("shared", "[2]", tc.transitiveExtra)+`</dependencies>`),
				fixturePom("shared", "1", ""), fixturePom("shared", "2", `<dependencies>`+fixtureDependency("leaf", "1", "")+`</dependencies>`), fixturePom("leaf", "1", ""))
			found := false
			var visit func(Dependency)
			visit = func(node Dependency) {
				found = found || node.ArtifactId == "leaf"
				if node.ArtifactId == "shared" && node.Version != "2" {
					t.Fatalf("wrong selected version: %+v", node)
				}
				if tc.name == "rejected direct test scope" && (node.ArtifactId == "shared" || node.ArtifactId == "leaf") && node.Scope != scopeTest {
					t.Fatalf("direct scope lost during version mediation: %+v", node)
				}
				for _, child := range node.Children {
					visit(child)
				}
			}
			visit(*tree)
			if found != tc.wantLeaf {
				t.Fatalf("leaf present=%t, want=%t", found, tc.wantLeaf)
			}
		})
	}
}
