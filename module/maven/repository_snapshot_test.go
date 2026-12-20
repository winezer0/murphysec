package maven

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/vifraa/gopom"
)

func TestMavenPrivateSnapshotMetadataAndBasePom(t *testing.T) {
	for _, timestamped := range []bool{false, true} {
		name := "base-pom"
		if timestamped {
			name = "timestamped-latin1"
		}
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/fixture/library/1-SNAPSHOT/maven-metadata.xml":
					if !timestamped {
						http.NotFound(w, r)
						return
					}
					_, _ = w.Write([]byte(`<?xml version="1.0" encoding="ISO-8859-1"?><metadata><versioning><snapshotVersions><snapshotVersion><extension>pom</extension><value>1-20261220.100000-1</value></snapshotVersion></snapshotVersions></versioning></metadata>`))
				case "/fixture/library/1-SNAPSHOT/library-1-SNAPSHOT.pom":
					if timestamped {
						http.NotFound(w, r)
						return
					}
					_, _ = w.Write([]byte(`<project>` + fixturePom("library", "1-SNAPSHOT", " ") + `</project>`))
				case "/fixture/library/1-SNAPSHOT/library-1-20261220.100000-1.pom":
					_, _ = w.Write([]byte(`<project>` + fixturePom("library", "1-SNAPSHOT", " ") + `</project>`))
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			ctx := withRepositories(context.Background(), []gopom.Repository{{ID: "private-snapshots", URL: server.URL}})
			resolver := NewPomResolver(ctx, nil)
			if _, err := resolver.ResolvePom(ctx, Coordinate{GroupId: "fixture", ArtifactId: "library", Version: "1-SNAPSHOT"}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestMavenRepositoryURLsUseEffectiveInheritedProperties(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<project>` + fixturePom("leaf", "1", "") + `</project>`))
	}))
	defer server.Close()
	ctx := context.Background()
	resolver := NewPomResolver(ctx, nil)
	addRepositoryFixture(t, resolver, "parent", repositoryXML("private", "${private.url}")+`<properties><private.url>https://unused.invalid</private.url></properties>`)
	addRepositoryFixture(t, resolver, "root", `<parent><groupId>fixture</groupId><artifactId>parent</artifactId><version>1</version></parent><properties><private.url>`+server.URL+`</private.url></properties><dependencies>`+fixtureDependency("leaf", "1", "")+`</dependencies>`)
	tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	if len(tree.Children) != 1 {
		t.Fatal("dependency missing")
	}
	pom, err := resolver.ResolvePom(withRepositories(ctx, []gopom.Repository{{ID: "private", URL: server.URL}}), Coordinate{GroupId: "fixture", ArtifactId: "leaf", Version: "1"})
	if err != nil || pom.Coordinate.ArtifactId != "leaf" {
		t.Fatalf("effective repository failed: %v", err)
	}
	root, err := resolver.ResolvePom(ctx, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	if err != nil || len(root.repositories) != 1 || root.repositories[0].URL != server.URL {
		t.Fatalf("parent repository overrode child properties: %+v, %v", root, err)
	}
}

func TestMavenCircularImportedBomTerminates(t *testing.T) {
	ctx := context.Background()
	resolver := NewPomResolver(ctx, nil)
	addRepositoryFixture(t, resolver, "root", `<dependencyManagement><dependencies>`+fixtureDependency("root", "1", "<type>pom</type><scope>import</scope>")+`</dependencies></dependencyManagement><dependencies>`+fixtureDependency("known", "1", "")+`</dependencies>`)
	tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	if len(tree.Children) != 1 || tree.Children[0].ArtifactId != "known" {
		t.Fatal("circular BOM removed known component")
	}
}

func TestMavenProjectDefaultRepositoryPrecedesLibraryRepositories(t *testing.T) {
	ctx := context.Background()
	resolver := NewPomResolver(ctx, nil)
	resolver.fetcher.settings = &UserConfig{Remotes: []string{"https://central.invalid"}}
	addRepositoryFixture(t, resolver, "root", repositoryXML("project", "https://project.invalid"))
	addRepositoryFixture(t, resolver, "library", repositoryXML("library", "https://library.invalid"))
	root, err := resolver.ResolvePom(ctx, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	if err != nil {
		t.Fatal(err)
	}
	library, err := resolver.ResolvePom(withRepositories(ctx, root.repositories), Coordinate{GroupId: "fixture", ArtifactId: "library", Version: "1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(library.repositories) != 3 || library.repositories[0].ID != "project" || library.repositories[1].ID != "central" || library.repositories[2].ID != "library" {
		t.Fatalf("incorrect requesting-project repository precedence: %+v", library.repositories)
	}
}
