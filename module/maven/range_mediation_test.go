package maven

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/scanerr"
)

func TestMavenHardRequirementsMediateIndependentlyOfOrder(t *testing.T) {
	for _, tc := range []struct{ name, left, right, want, issue string }{
		{"hard pin overrides soft", "[2]", "1", "2", ""},
		{"intersect intervals", "[1,4)", "[2,3]", "3", ""},
		{"union intersect interval", "[1,2],[4,5]", "[2,4]", "4", ""},
		{"pin intersects interval", "[2]", "[1,3)", "2", ""},
		{"incompatible pins", "[2]", "[3]", "", mavenRangeConflict},
		{"disjoint intervals", "[1,2)", "[3,4]", "", mavenRangeConflict},
		{"invalid range", "[broken", "1", "", mavenRangeInvalid},
	} {
		for _, reverse := range []bool{false, true} {
			name := tc.name
			if reverse {
				name += "/reversed"
			}
			t.Run(name, func(t *testing.T) {
				ctx := scanerr.WithCtx(context.Background())
				roots := fixtureDependency("left", "1", "") + fixtureDependency("right", "1", "")
				if reverse {
					roots = fixtureDependency("right", "1", "") + fixtureDependency("left", "1", "")
				}
				resolver := mediationResolver(t, ctx, `<dependencies>`+roots+`</dependencies>`,
					fixturePom("left", "1", `<dependencies>`+fixtureDependency("target", tc.left, "")+`</dependencies>`),
					fixturePom("right", "1", `<dependencies>`+fixtureDependency("target", tc.right, "")+`</dependencies>`),
					fixturePom("target", "1", ""), fixturePom("target", "2", ""), fixturePom("target", "3", ""), fixturePom("target", "4", ""))
				tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
				for _, branch := range tree.Children {
					if len(branch.Children) != 1 || branch.Children[0].Version != tc.want || branch.Children[0].VersionSource == "" {
						t.Fatalf("version selection = %+v, want %q", branch, tc.want)
					}
				}
				warnings := scanerr.GetAll(ctx)
				if tc.issue == "" && len(warnings) != 0 {
					t.Fatalf("unexpected coverage gap: %+v", warnings)
				}
				if tc.issue != "" && (len(warnings) != 1 || warnings[0].Kind != scanerr.KindMavenVersionResolution || !strings.HasPrefix(warnings[0].Content, tc.issue)) {
					t.Fatalf("missing range diagnostic: %+v", warnings)
				}
			})
		}
	}
}

func TestMavenDirectPreferenceWithTransitiveLiteralRange(t *testing.T) {
	for _, tc := range []struct{ name, direct, want string }{
		{"ordinary", "33.7.2-jre", "33.7.2-jre"},
		{"strict", "[33.7.2-jre]", "33.7.2-jre"},
		{"outside range", "9.0", "33.8.0-jre"},
	} {
		for _, reversed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reversed=%t", tc.name, reversed), func(t *testing.T) {
				roots := fixtureDependency("target", tc.direct, "") + fixtureDependency("bridge", "1", "")
				if reversed {
					roots = fixtureDependency("bridge", "1", "") + fixtureDependency("target", tc.direct, "")
				}
				ctx := scanerr.WithCtx(context.Background())
				resolver := mediationResolver(t, ctx, "<dependencies>"+roots+"</dependencies>",
					fixturePom("bridge", "1", "<dependencies>"+fixtureDependency("target", "[10.+,)", "")+"</dependencies>"),
					fixturePom("target", "9.0", ""), fixturePom("target", "33.7.2-jre", ""), fixturePom("target", "33.8.0-jre", ""))
				tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
				var visit func(*Dependency)
				found := 0
				visit = func(dep *Dependency) {
					if dep.ArtifactId == "target" {
						found++
						if dep.Version != tc.want {
							t.Fatalf("version=%q declaration=%q want=%q", dep.Version, dep.DeclaredVersion, tc.want)
						}
					}
					for i := range dep.Children {
						visit(&dep.Children[i])
					}
				}
				visit(tree)
				if found != 2 || len(scanerr.GetAll(ctx)) != 0 {
					t.Fatalf("occurrences=%d diagnostics=%+v", found, scanerr.GetAll(ctx))
				}
			})
		}
	}
}

func TestMavenMediationRemovesSupersededDescendantsAndConstraints(t *testing.T) {
	ctx := scanerr.WithCtx(context.Background())
	resolver := mediationResolver(t, ctx, `<dependencies>`+fixtureDependency("left", "1", "")+fixtureDependency("right", "1", "")+fixtureDependency("shared", "1", "")+`</dependencies>`,
		fixturePom("left", "1", `<dependencies>`+fixtureDependency("target", "1", "")+`</dependencies>`),
		fixturePom("right", "1", `<dependencies>`+fixtureDependency("target", "[2]", "")+`</dependencies>`),
		fixturePom("target", "1", `<dependencies>`+fixtureDependency("shared", "[9]", "")+fixtureDependency("discarded", "[8]", "")+`</dependencies>`),
		fixturePom("target", "2", `<dependencies>`+fixtureDependency("selected", "[3]", "")+`</dependencies>`),
		fixturePom("shared", "1", ""), fixturePom("shared", "9", ""), fixturePom("selected", "3", ""))
	tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	if tree.Children[2].Version != "1" || len(tree.Children[0].Children[0].Children) != 1 || tree.Children[0].Children[0].Children[0].ArtifactId != "selected" {
		t.Fatalf("discarded POM facts survived: %+v", tree)
	}
	if warnings := scanerr.GetAll(ctx); len(warnings) != 0 {
		t.Fatalf("discarded missing POM leaked a final diagnostic: %+v", warnings)
	}
}

func TestMavenRangeConflictRetainsUnversionedIdentity(t *testing.T) {
	ctx := scanerr.WithCtx(context.Background())
	resolver := mediationResolver(t, ctx, `<dependencies>`+fixtureDependency("target", "[1,3)", `<classifier>linux-x86_64</classifier>`)+`</dependencies>`)
	tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	deps := convDeps(tree.Children)
	preserveDeclarations(deps)
	if len(deps) != 1 || deps[0].CompVersion != "" || deps[0].DeclaredVersion != "[1,3)" || deps[0].VersionSource != model.VersionSourceUnresolved || deps[0].MavenClassifier != "linux-x86_64" || len(deps[0].Dependencies) != 0 {
		t.Fatalf("unresolved identity/evidence lost: %+v", deps)
	}
	if warnings := scanerr.GetAll(ctx); len(warnings) != 1 || !strings.HasPrefix(warnings[0].Content, mavenRangeCatalog) {
		t.Fatalf("missing catalog coverage gap: %+v", warnings)
	}
}

func TestMavenRangeMediationDoesNotMixClassifiers(t *testing.T) {
	tree := mediationTree(t, `<dependencies>`+fixtureDependency("target", "[2]", `<classifier>linux-x86_64</classifier>`)+fixtureDependency("target", "1", `<classifier>osx-aarch_64</classifier>`)+`</dependencies>`, fixturePom("target", "1", ""), fixturePom("target", "2", ""))
	if len(tree.Children) != 2 || tree.Children[0].Version != "2" || tree.Children[1].Version != "1" {
		t.Fatalf("classifier constraints collided: %+v", tree)
	}
}

func TestMavenNonconvergingConstraintsRemainUnresolved(t *testing.T) {
	ctx := scanerr.WithCtx(context.Background())
	resolver := mediationResolver(t, ctx, `<dependencies>`+fixtureDependency("target", "1", "")+`</dependencies>`,
		fixturePom("target", "1", `<dependencies>`+fixtureDependency("target", "[2]", "")+`</dependencies>`), fixturePom("target", "2", ""))
	tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	if len(tree.Children) != 1 || tree.Children[0].Version != "" || len(tree.Children[0].Children) != 0 {
		t.Fatalf("unstable selected graph escaped: %+v", tree)
	}
	if warnings := scanerr.GetAll(ctx); len(warnings) != 1 || warnings[0].Content != mavenMediationUnstable {
		t.Fatalf("unstable graph diagnostic = %+v", warnings)
	}
}
