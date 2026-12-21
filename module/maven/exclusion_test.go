package maven

import (
	"context"
	"strings"
	"testing"

	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/scanerr"
)

func TestExclusionMatchesCoordinates(t *testing.T) {
	for _, test := range []struct {
		name, group, artifact, queryGroup, queryArtifact string
		want                                             bool
	}{
		{"exact", "org.bouncycastle", "bcprov-jdk15on", "org.bouncycastle", "bcprov-jdk15on", true},
		{"group wildcard", "*", "bcprov-jdk15on", "org.bouncycastle", "bcprov-jdk15on", true},
		{"artifact wildcard", "org.bouncycastle", "*", "org.bouncycastle", "bcprov-jdk15on", true},
		{"all", "*", "*", "org.bouncycastle", "bcprov-jdk15on", true},
		{"other group", "org.bouncycastle", "*", "other", "bcprov-jdk15on", false},
		{"other artifact", "*", "bcprov-jdk15on", "org.bouncycastle", "bcpkix-jdk15on", false},
		{"coordinate boundary", "ab", "c", "a", "bc", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			exclusions := newExclusionMap(nil, []gopom.Exclusion{{GroupID: test.group, ArtifactID: test.artifact}})
			if got := exclusions.Has(test.queryGroup, test.queryArtifact); got != test.want {
				t.Fatalf("Has(%q, %q) = %t, want %t", test.queryGroup, test.queryArtifact, got, test.want)
			}
		})
	}
}

func TestExclusionPathsUseSelectedOccurrence(t *testing.T) {
	for _, order := range []string{"restricted first", "unrestricted first", "restricted only"} {
		t.Run(order, func(t *testing.T) {
			restricted := `<dependency><groupId>fixture</groupId><artifactId>restricted</artifactId><version>1</version><exclusions><exclusion><groupId>org.bouncycastle</groupId><artifactId>*</artifactId></exclusion></exclusions></dependency>`
			open := `<dependency><groupId>fixture</groupId><artifactId>open</artifactId><version>1</version></dependency>`
			dependencies := restricted + open
			if order == "unrestricted first" {
				dependencies = open + restricted
			}
			if order == "restricted only" {
				dependencies = restricted
			}
			shared := `<dependency><groupId>fixture</groupId><artifactId>shared</artifactId><version>1</version></dependency>`
			leaf := `<dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk15on</artifactId><version>1.70</version></dependency>`
			ctx := context.Background()
			resolver := NewPomResolver(ctx, nil)
			for _, fixture := range []struct{ group, artifact, version, deps string }{
				{"fixture", "root", "1", dependencies},
				{"fixture", "restricted", "1", shared},
				{"fixture", "open", "1", shared},
				{"fixture", "shared", "1", leaf},
				{"org.bouncycastle", "bcprov-jdk15on", "1.70", ""},
			} {
				project, err := parsePom(strings.NewReader(`<project><modelVersion>4.0.0</modelVersion><groupId>` + fixture.group + `</groupId><artifactId>` + fixture.artifact + `</artifactId><version>` + fixture.version + `</version><dependencies>` + fixture.deps + `</dependencies></project>`))
				if err != nil {
					t.Fatal(err)
				}
				resolver.addPom(&UnresolvedPom{Project: project})
			}
			tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
			wantBranches := 2
			if order == "restricted only" {
				wantBranches = 1
			}
			if len(tree.Children) != wantBranches {
				t.Fatalf("root branches = %d, want %d", len(tree.Children), wantBranches)
			}
			for _, branch := range tree.Children {
				if len(branch.Children) != 1 || branch.Children[0].ArtifactId != "shared" {
					t.Fatalf("shared dependency missing: %+v", branch)
				}
				leaves := branch.Children[0].Children
				if order != "unrestricted first" {
					if len(leaves) != 0 {
						t.Fatalf("excluded path retains dependency: %+v", leaves)
					}
				} else if branch.ArtifactId == "open" && (len(leaves) != 1 || leaves[0].Name() != "org.bouncycastle:bcprov-jdk15on" || leaves[0].Version != "1.70") {
					t.Fatalf("selected unexcluded path lost dependency: %+v", leaves)
				}
			}
		})
	}
}

func TestExclusionContextIdentityAndInheritance(t *testing.T) {
	parent := newExclusionMap(nil, []gopom.Exclusion{{GroupID: "org.bouncycastle", ArtifactID: "*"}})
	child := newExclusionMap(parent, []gopom.Exclusion{{GroupID: "other", ArtifactID: "leaf"}})
	reordered := newExclusionMap(nil, []gopom.Exclusion{
		{GroupID: "other", ArtifactID: "leaf"},
		{GroupID: "org.bouncycastle", ArtifactID: "*"},
		{GroupID: "other", ArtifactID: "leaf"},
	})
	if child.key() != reordered.key() || child.key() == parent.key() {
		t.Fatal("exclusion identity must ignore order and duplicates but preserve inherited rules")
	}
	if !child.Has("org.bouncycastle", "bcprov-jdk15on") || !child.Has("other", "leaf") || parent.Has("other", "leaf") {
		t.Fatal("child exclusions must inherit without modifying sibling/parent paths")
	}
	var empty *exclusionMap
	if empty.Has("org.bouncycastle", "bcprov-jdk15on") || empty.key() != "" || newExclusionMap(nil, nil) != nil {
		t.Fatal("empty exclusions must not filter dependencies")
	}
}

func TestExclusionContextCycleTerminates(t *testing.T) {
	ctx := scanerr.WithCtx(context.Background())
	resolver := NewPomResolver(ctx, nil)
	project, err := parsePom(strings.NewReader(`<project><modelVersion>4.0.0</modelVersion><groupId>fixture</groupId><artifactId>root</artifactId><version>1</version><dependencies><dependency><groupId>fixture</groupId><artifactId>root</artifactId><version>1</version><exclusions><exclusion><groupId>org.bouncycastle</groupId><artifactId>*</artifactId></exclusion></exclusions></dependency></dependencies></project>`))
	if err != nil {
		t.Fatal(err)
	}
	resolver.addPom(&UnresolvedPom{Project: project})
	tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	if len(tree.Children) != 0 {
		t.Fatalf("source self-dependency must be rejected despite different exclusions: %+v", tree)
	}
	warnings := scanerr.GetAll(ctx)
	if len(warnings) != 1 || warnings[0].Kind != scanerr.KindMavenDependencyCycle {
		t.Fatalf("cycle diagnostic = %+v", warnings)
	}
}
