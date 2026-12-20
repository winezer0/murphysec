package maven

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/scanerr"
)

const catalogFixture = `<metadata><versioning><versions><version>1.9</version><version>1.10</version><version>2.0</version></versions></versioning></metadata>`

func TestMavenRangeCatalogUsesConfiguredMirrorAndBackup(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusUnauthorized, http.StatusServiceUnavailable, http.StatusOK, 0} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var originRequests, mirrorRequests, backupRequests atomic.Int32
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { originRequests.Add(1); http.NotFound(w, r) }))
			defer origin.Close()
			mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mirrorRequests.Add(1)
				user, password, _ := r.BasicAuth()
				if user != "mirror-reader" || password != "mirror-secret" {
					t.Error("catalog mirror received incorrect credentials")
				}
				if status == 0 {
					<-r.Context().Done()
					return
				}
				w.WriteHeader(status)
				fmt.Fprint(w, `<invalid>`)
			}))
			defer mirror.Close()
			backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				backupRequests.Add(1)
				user, password, _ := r.BasicAuth()
				if user != "backup-reader" || password != "backup-secret" {
					t.Error("catalog backup received incorrect credentials")
				}
				switch r.URL.Path {
				case "/fixture/target/maven-metadata.xml":
					fmt.Fprint(w, catalogFixture)
				case "/fixture/target/1.10/target-1.10.pom":
					fmt.Fprint(w, `<project>`+fixturePom("target", "1.10", "")+`</project>`)
				default:
					t.Errorf("unexpected catalog/POM path = %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer backup.Close()
			if status == 0 {
				previous := http.DefaultClient
				http.DefaultClient = &http.Client{Timeout: 100 * time.Millisecond}
				t.Cleanup(func() { http.DefaultClient = previous })
			}
			ctx := scanerr.WithCtx(context.Background())
			resolver := mediationResolver(t, ctx, `<dependencies>`+fixtureDependency("target", "[1,2)", "")+`</dependencies>`)
			resolver.fetcher.settings = &UserConfig{
				repositories: []gopom.Repository{{ID: "central", URL: origin.URL}, {ID: "backup", URL: backup.URL}},
				mirrors:      []repositoryMirror{{ID: "mirror", URL: mirror.URL, MirrorOf: "central"}},
				servers:      map[string]repositoryCredentials{"mirror": {Username: "mirror-reader", Password: "mirror-secret"}, "backup": {Username: "backup-reader", Password: "backup-secret"}},
			}
			tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
			if len(tree.Children) != 1 || tree.Children[0].Version != "1.10" || len(scanerr.GetAll(ctx)) != 0 {
				t.Fatalf("catalog selection = %+v warnings=%+v", tree, scanerr.GetAll(ctx))
			}
			wantMirror := int32(2)
			if status == http.StatusServiceUnavailable || status == 0 {
				wantMirror = 4
			}
			if originRequests.Load() != 0 || mirrorRequests.Load() != wantMirror || backupRequests.Load() != 2 {
				t.Fatalf("catalog routing or per-graph cache = %d/%d/%d", originRequests.Load(), mirrorRequests.Load(), backupRequests.Load())
			}
		})
	}
}

func TestMavenLocalRangeCatalogReadsRepositoryIDMetadata(t *testing.T) {
	for _, file := range []string{"maven-metadata.xml", "maven-metadata-local.xml", "maven-metadata-private.xml"} {
		t.Run(file, func(t *testing.T) {
			base := t.TempDir()
			path := filepath.Join(base, "fixture", "target", file)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(catalogFixture), 0600); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			resolver := mediationResolver(t, ctx, `<dependencies>`+fixtureDependency("target", "[1,2)", "")+`</dependencies>`, fixturePom("target", "1.10", ""))
			resolver.fetcher.remotes = []M2Remote{newLocalRemote(base)}
			tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
			if tree.Children[0].Version != "1.10" {
				t.Fatalf("local catalog ignored: %+v", tree)
			}
		})
	}
}

func TestMavenCatalogValidationAndRepositoryPolicies(t *testing.T) {
	for _, tc := range []struct {
		body  string
		valid bool
	}{
		{catalogFixture, true}, {`<metadata><versioning><versions/></versioning></metadata>`, true},
		{`<html/>`, false}, {`<metadata/>`, false}, {`<metadata>`, false},
	} {
		if _, valid := parseVersionCatalog([]byte(tc.body)); valid != tc.valid {
			t.Errorf("catalog validity = %v for %s", valid, tc.body)
		}
	}
	for _, tc := range []struct {
		releases, snapshots bool
		want                string
	}{
		{true, false, "2"}, {false, true, "3-SNAPSHOT"}, {true, true, "3-SNAPSHOT"}, {false, false, ""},
	} {
		ctx := context.Background()
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `<metadata><versioning><versions><version>2</version><version>3-SNAPSHOT</version></versions></versioning></metadata>`)
		}))
		resolver := NewPomResolver(ctx, nil)
		resolver.fetcher.settings = &UserConfig{repositories: []gopom.Repository{{ID: "private", URL: server.URL, Releases: gopom.RepositoryPolicy{Enabled: fmt.Sprint(tc.releases)}, Snapshots: gopom.RepositoryPolicy{Enabled: fmt.Sprint(tc.snapshots)}}}}
		m := versionSelector{ctx: ctx, resolver: resolver, catalogs: map[pomCacheKey]versionCatalog{}}
		choice := m.chooseVersion(dependencyIdentity{group: "fixture", artifact: "target", typ: "jar"}, []versionRequirement{{version: "[1,4)", ctx: ctx}})
		server.Close()
		if choice.version != tc.want {
			t.Fatalf("repository policy selection = %+v want %s", choice, tc.want)
		}
	}
}

func TestMavenCatalogCancellationStopsOtherRepositories(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var backupRequests atomic.Int32
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { cancel(); <-r.Context().Done() }))
	defer first.Close()
	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { backupRequests.Add(1); fmt.Fprint(w, catalogFixture) }))
	defer backup.Close()
	resolver := NewPomResolver(ctx, nil)
	resolver.fetcher.settings = &UserConfig{repositories: []gopom.Repository{{ID: "first", URL: first.URL}, {ID: "backup", URL: backup.URL}}}
	m := versionSelector{ctx: ctx, resolver: resolver, catalogs: map[pomCacheKey]versionCatalog{}}
	choice := m.chooseVersion(dependencyIdentity{group: "fixture", artifact: "target", typ: "jar"}, []versionRequirement{{version: "[1,2)", ctx: ctx}})
	if ctx.Err() == nil || backupRequests.Load() != 0 || choice.version != "" || len(m.catalogs) != 0 {
		t.Fatalf("canceled catalog selection leaked: %+v requests=%d cache=%d", choice, backupRequests.Load(), len(m.catalogs))
	}
}

func TestMavenCatalogCacheIsIsolatedByRepositoryContext(t *testing.T) {
	ctx := context.Background()
	resolver := NewPomResolver(ctx, nil)
	m := versionSelector{ctx: ctx, resolver: resolver, catalogs: map[pomCacheKey]versionCatalog{}}
	for _, version := range []string{"1", "2"} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `<metadata><versioning><versions><version>%s</version></versions></versioning></metadata>`, version)
		}))
		path := withRepositories(ctx, []gopom.Repository{{ID: "private", URL: server.URL}})
		choice := m.chooseVersion(dependencyIdentity{group: "fixture", artifact: "target", typ: "jar"}, []versionRequirement{{version: "[1,3)", ctx: path}})
		server.Close()
		if choice.version != version || choice.issue != "" {
			t.Fatalf("repository context choice = %+v", choice)
		}
	}
	if len(m.catalogs) != 2 {
		t.Fatalf("repository cache entries = %d", len(m.catalogs))
	}
}
