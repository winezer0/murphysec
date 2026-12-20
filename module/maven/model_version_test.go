package maven

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/winezer0/murphysec/v3/scanerr"
)

func TestSourceProjectVersionDoesNotDiscardDependencyFacts(t *testing.T) {
	for _, test := range []struct {
		name, parent, version string
		warning               bool
	}{
		{"range inheritance", "[1,3)", "", true},
		{"fixed inheritance", "2", "2", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := scanerr.WithCtx(context.Background())
			resolver := mediationResolver(t, ctx, "", fixturePom("parent", "2", `<dependencyManagement><dependencies>`+fixtureDependency("target", "2", "")+`</dependencies></dependencyManagement>`), fixturePom("target", "2", `<dependencies>`+fixtureDependency("leaf", "1", "")+`</dependencies>`), fixturePom("leaf", "1", ""))
			source, err := parseUnresolvedPom([]byte(`<project><parent><groupId>fixture</groupId><artifactId>parent</artifactId><version>` + test.parent + `</version></parent><artifactId>root</artifactId><dependencies>` + fixtureDependency("target", "", "") + `</dependencies></project>`))
			if err != nil {
				t.Fatal(err)
			}
			resolver.addPom(source)
			tree := buildProjectDepTree(ctx, resolver, source)
			if tree.Version != test.version || len(tree.Children) != 1 || tree.Children[0].Version != "2" || len(tree.Children[0].Children) != 1 || tree.Children[0].Children[0].ArtifactId != "leaf" {
				t.Fatalf("project or dependency facts incorrect: %+v", tree)
			}
			warnings := scanerr.GetAll(ctx)
			if test.warning {
				if len(warnings) != 1 || warnings[0].Kind != scanerr.KindMavenModelUnsupported {
					t.Fatalf("missing model diagnostic: %+v", warnings)
				}
			} else if len(warnings) != 0 {
				t.Fatalf("unexpected warnings: %+v", warnings)
			}
		})
	}
}

func TestMavenModelRangeUpdatesParentProperties(t *testing.T) {
	ctx := scanerr.WithCtx(context.Background())
	root := `<parent><groupId>fixture</groupId><artifactId>parent</artifactId><version>[1,3)</version></parent><dependencies>` + fixtureDependency("target", "${project.parent.version}", "") + `</dependencies>`
	resolver := mediationResolver(t, ctx, root, fixturePom("parent", "1", ""), fixturePom("parent", "2", ""), fixturePom("target", "2", ""))
	tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	if len(tree.Children) != 1 || tree.Children[0].Version != "2" || len(scanerr.GetAll(ctx)) != 0 {
		t.Fatalf("selected parent property was not used: %+v warnings=%+v", tree, scanerr.GetAll(ctx))
	}
}

func TestMavenRelativeParentChecksRangeAndGroup(t *testing.T) {
	for _, test := range []struct{ name, group, requirement, want string }{
		{"matching local range", "fixture", "[1,3)", "1"},
		{"local outside range", "fixture", "[2,3)", "2"},
		{"local wrong group", "other", "[1,3)", "2"},
		{"local fixed mismatch", "fixture", "2", "2"},
	} {
		t.Run(test.name, func(t *testing.T) {
			base := t.TempDir()
			localParent := `<project><groupId>` + test.group + `</groupId><artifactId>parent</artifactId><version>1</version></project>`
			writeProfilePom(t, filepath.Join(base, "pom.xml"), localParent)
			root := `<parent><groupId>fixture</groupId><artifactId>parent</artifactId><version>` + test.requirement + `</version></parent><dependencies>` + fixtureDependency("target", "${project.parent.version}", "") + `</dependencies>`
			resolver := mediationResolver(t, context.Background(), root, fixturePom("parent", "2", ""), fixturePom("target", "1", ""), fixturePom("target", "2", ""))
			coordinate := Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"}
			resolver.fetcher.projects[coordinate].Path = filepath.Join(base, "child", "pom.xml")
			tree := BuildDepTree(context.Background(), resolver, coordinate)
			if len(tree.Children) != 1 || tree.Children[0].Version != test.want {
				t.Fatalf("relative parent incorrectly selected: %+v", tree)
			}
		})
	}
}

func TestMavenCircularRangeBOMPreservesKnownManagement(t *testing.T) {
	ctx := scanerr.WithCtx(context.Background())
	importBOM := func(artifact string) string {
		return `<dependencyManagement><dependencies>` + fixtureDependency(artifact, "[1,3)", `<type>pom</type><scope>import</scope>`) + `</dependencies></dependencyManagement>`
	}
	root := importBOM("bom") + `<dependencies>` + fixtureDependency("target", "", "") + `</dependencies>`
	bom := `<dependencyManagement><dependencies>` + fixtureDependency("other-bom", "[1,3)", `<type>pom</type><scope>import</scope>`) + fixtureDependency("target", "2", "") + `</dependencies></dependencyManagement>`
	resolver := mediationResolver(t, ctx, root, fixturePom("bom", "2", bom), fixturePom("other-bom", "2", importBOM("bom")), fixturePom("target", "2", ""))
	tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	if len(tree.Children) != 1 || tree.Children[0].Version != "2" || len(scanerr.GetAll(ctx)) == 0 {
		t.Fatalf("model cycle lost facts or coverage diagnostic: %+v warnings=%+v", tree, scanerr.GetAll(ctx))
	}
}
