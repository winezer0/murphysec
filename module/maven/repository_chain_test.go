package maven

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/env"
	"github.com/winezer0/murphysec/v3/toolver"
)

func repositoryXML(id, location string) string {
	return `<repositories><repository><id>` + id + `</id><url>` + location + `</url></repository></repositories>`
}

func addRepositoryFixture(t *testing.T, resolver *PomResolver, artifact, body string) {
	t.Helper()
	pom, err := parseUnresolvedPom([]byte(`<project>` + fixturePom(artifact, "1", body) + `</project>`))
	if err != nil {
		t.Fatal(err)
	}
	resolver.addPom(pom)
}

func TestMavenPrivateRepositoryRetainsDownstreamComponents(t *testing.T) {
	for _, source := range []string{"project", "parent", "active-profile", "settings-profile", "project-settings", "project-settings-profile"} {
		t.Run(source, func(t *testing.T) {
			directory := isolatedMavenHome(t)
			central := env.MavenCentral
			env.MavenCentral = ""
			t.Cleanup(func() { env.MavenCentral = central })
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				user, password, ok := r.BasicAuth()
				if !ok || user != "reader" || password != "secret" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				requests++
				switch r.URL.Path {
				case "/fixture/library/1/library-1.pom":
					_, _ = w.Write([]byte(`<?xml version="1.0" encoding="ISO-8859-1"?><project>` + fixturePom("library", "1", `<dependencyManagement><dependencies>`+fixtureDependency("bom", "1", "<type>pom</type><scope>import</scope>")+`</dependencies></dependencyManagement><dependencies><dependency><groupId>fixture</groupId><artifactId>leaf</artifactId></dependency></dependencies>`) + `</project>`))
				case "/fixture/bom/1/bom-1.pom":
					_, _ = w.Write([]byte(`<project>` + fixturePom("bom", "1", `<dependencyManagement><dependencies>`+fixtureDependency("leaf", "2", "")+`</dependencies></dependencyManagement>`) + `</project>`))
				case "/fixture/leaf/2/leaf-2.pom":
					_, _ = w.Write([]byte(`<project>` + fixturePom("leaf", "2", "") + `</project>`))
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			repo := repositoryXML("private", server.URL)
			settings := `<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0"><servers><server><id>private</id><username>reader</username><password>secret</password></server></servers>`
			if source == "settings-profile" {
				settings += `<activeProfiles><activeProfile>private</activeProfile></activeProfiles><profiles><profile><id>private</id>` + repo + `</profile></profiles>`
			}
			settings += `</settings>`
			path := filepath.Join(directory, "settings.xml")
			if err := os.WriteFile(path, []byte(settings), 0600); err != nil {
				t.Fatal(err)
			}
			config := &toolver.Config{Maven: toolver.Maven{MavenSettingPath: path}}
			if source == "project-settings" || source == "project-settings-profile" {
				config.Maven.MavenVersion = "4"
				projectSettings := repo
				if source == "project-settings-profile" {
					projectSettings = `<activeProfiles><activeProfile>private</activeProfile></activeProfiles><profiles><profile><id>private</id>` + repo + `</profile></profiles>`
				}
				writeProfilePom(t, filepath.Join(directory, ".mvn", "settings.xml"), `<settings>`+projectSettings+`</settings>`)
			}
			ctx := toolver.WithConfig(context.Background(), config)
			resolver, err := prepareResolver(ctx, directory)
			if err != nil {
				t.Fatal(err)
			}
			body := `<dependencies>` + fixtureDependency("library", "1", "") + `</dependencies>`
			switch source {
			case "project":
				body += repo
			case "parent":
				body += `<parent><groupId>fixture</groupId><artifactId>parent</artifactId><version>1</version></parent>`
				addRepositoryFixture(t, resolver, "parent", repo)
			case "active-profile":
				body += `<profiles><profile><id>private</id><activation><activeByDefault>true</activeByDefault></activation>` + repo + `</profile></profiles>`
			}
			addRepositoryFixture(t, resolver, "root", body)
			tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
			if len(tree.Children) != 1 || len(tree.Children[0].Children) != 1 || tree.Children[0].Children[0].ArtifactId != "leaf" || tree.Children[0].Children[0].Version != "2" {
				t.Fatalf("private BOM/transitive component or edge missing: %+v", tree)
			}
			if requests < 3 {
				t.Fatalf("private chain was not fetched: %d", requests)
			}
		})
	}
}

func TestMavenRepositoryCachesAreScoped(t *testing.T) {
	makeServer := func(leaf string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/fixture/library/1/library-1.pom" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(`<project>` + fixturePom("library", "1", `<dependencies>`+fixtureDependency(leaf, "1", "")+`</dependencies>`) + `</project>`))
		}))
	}
	first := makeServer("first")
	defer first.Close()
	second := makeServer("second")
	defer second.Close()
	ctx := context.Background()
	resolver := NewPomResolver(ctx, nil)
	coordinate := Coordinate{GroupId: "fixture", ArtifactId: "library", Version: "1"}
	missing := withRepositories(ctx, []gopom.Repository{{ID: "private", URL: first.URL + "/missing"}})
	if _, err := resolver.ResolvePom(missing, coordinate); err == nil {
		t.Fatal("missing repository unexpectedly succeeded")
	}
	for _, tc := range []struct{ url, leaf string }{{first.URL, "first"}, {second.URL, "second"}, {first.URL, "first"}} {
		scoped := withRepositories(ctx, []gopom.Repository{{ID: "private", URL: tc.url}})
		pom, err := resolver.ResolvePom(scoped, coordinate)
		if err != nil || len(pom.ListDependencies()) != 1 || pom.ListDependencies()[0].ArtifactID != tc.leaf {
			t.Fatalf("repository cache crossed module context: %+v, %v", pom, err)
		}
	}
}

func TestMavenLibraryRepositoryIsPathScoped(t *testing.T) {
	leafServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<project>` + fixturePom("leaf", "1", "") + `</project>`))
	}))
	defer leafServer.Close()
	ctx := context.Background()
	resolver := NewPomResolver(ctx, nil)
	addRepositoryFixture(t, resolver, "root", `<dependencies>`+fixtureDependency("library", "1", "")+`</dependencies>`)
	addRepositoryFixture(t, resolver, "library", repositoryXML("library-repo", leafServer.URL)+`<dependencies>`+fixtureDependency("leaf", "1", "")+`</dependencies>`)
	tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	if len(tree.Children[0].Children) != 1 || tree.Children[0].Children[0].ArtifactId != "leaf" {
		t.Fatal("library repository not propagated")
	}
	if _, err := resolver.ResolvePom(ctx, Coordinate{GroupId: "fixture", ArtifactId: "leaf", Version: "1"}); err == nil {
		t.Fatal("library repository leaked to unrelated resolution")
	}
}
