package maven

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/scanerr"
)

func TestMavenConfiguredRepositoryFallbackHonorsMirrorAndCredentials(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusUnauthorized, http.StatusForbidden, http.StatusServiceUnavailable, http.StatusOK, 0} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var originRequests, mirrorRequests, backupRequests atomic.Int32
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { originRequests.Add(1); fmt.Fprint(w, `<project/>`) }))
			defer origin.Close()
			mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mirrorRequests.Add(1)
				user, password, _ := r.BasicAuth()
				if user != "mirror-user" || password != "mirror-secret" {
					t.Error("mirror received another repository's credentials")
				}
				if status == 0 {
					<-r.Context().Done()
					return
				}
				w.WriteHeader(status)
				fmt.Fprint(w, `<project>`)
			}))
			defer mirror.Close()
			backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				backupRequests.Add(1)
				user, password, _ := r.BasicAuth()
				if user != "backup-user" || password != "backup-secret" {
					t.Error("backup received another repository's credentials")
				}
				fmt.Fprint(w, `<project>`+fixturePom("library", "1", "")+`</project>`)
			}))
			defer backup.Close()
			if status == 0 {
				previous := http.DefaultClient
				http.DefaultClient = &http.Client{Timeout: 100 * time.Millisecond}
				t.Cleanup(func() { http.DefaultClient = previous })
			}
			ctx := scanerr.WithCtx(context.Background())
			resolver := NewPomResolver(ctx, nil)
			resolver.fetcher.settings = &UserConfig{
				repositories: []gopom.Repository{{ID: "central", URL: origin.URL}, {ID: "backup", URL: backup.URL}},
				mirrors:      []repositoryMirror{{ID: "mirror", URL: mirror.URL, MirrorOf: "central"}},
				servers:      map[string]repositoryCredentials{"central": {Username: "origin-user", Password: "origin-secret"}, "mirror": {Username: "mirror-user", Password: "mirror-secret"}, "backup": {Username: "backup-user", Password: "backup-secret"}},
			}
			pom, err := resolver.ResolvePom(ctx, Coordinate{GroupId: "fixture", ArtifactId: "library", Version: "1"})
			if err != nil || pom == nil || pom.Coordinate.ArtifactId != "library" {
				t.Fatalf("configured fallback failed: pom=%v err=%v", pom, err)
			}
			wantMirror := int32(1)
			if status == http.StatusServiceUnavailable || status == 0 {
				wantMirror = 2
			}
			if originRequests.Load() != 0 || mirrorRequests.Load() != wantMirror || backupRequests.Load() != 1 {
				t.Fatalf("routing=%d/%d/%d", originRequests.Load(), mirrorRequests.Load(), backupRequests.Load())
			}
			if warnings := scanerr.GetAll(ctx); len(warnings) != 0 {
				t.Fatalf("recovered metadata was marked incomplete: %v", warnings)
			}
		})
	}
}

func TestMavenFailedWildcardMirrorNeverBypassesToOriginalRepositories(t *testing.T) {
	var originalRequests, mirrorRequests atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { originalRequests.Add(1) }))
	defer origin.Close()
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mirrorRequests.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer mirror.Close()
	ctx := scanerr.WithCtx(context.Background())
	resolver := NewPomResolver(ctx, nil)
	resolver.fetcher.settings = &UserConfig{repositories: []gopom.Repository{{ID: "central", URL: origin.URL}, {ID: "backup", URL: origin.URL + "/backup"}}, mirrors: []repositoryMirror{{ID: "mirror", URL: mirror.URL, MirrorOf: "*"}}}
	addRepositoryFixture(t, resolver, "root", `<dependencies>`+fixtureDependency("library", "1", "")+`</dependencies>`)
	tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	if originalRequests.Load() != 0 || mirrorRequests.Load() != 2 {
		t.Fatalf("mirror bypassed or retry limit violated: original=%d mirror=%d", originalRequests.Load(), mirrorRequests.Load())
	}
	if tree == nil || len(tree.Children) != 1 || tree.Children[0].ArtifactId != "library" || len(tree.Children[0].Children) != 0 {
		t.Fatalf("known component lost or descendants invented: %v", tree)
	}
	warnings := scanerr.GetAll(ctx)
	if len(warnings) != 1 || warnings[0].Content != "Maven POM metadata unavailable: fixture:library:1" {
		t.Fatalf("coverage gap missing: %v", warnings)
	}
}

func TestMavenCancellationStopsConfiguredRepositoryFallback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var backupRequests atomic.Int32
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { cancel(); <-r.Context().Done() }))
	defer mirror.Close()
	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { backupRequests.Add(1) }))
	defer backup.Close()
	resolver := NewPomResolver(ctx, nil)
	resolver.fetcher.settings = &UserConfig{repositories: []gopom.Repository{{ID: "central", URL: "https://original.invalid"}, {ID: "backup", URL: backup.URL}}, mirrors: []repositoryMirror{{ID: "mirror", URL: mirror.URL, MirrorOf: "central"}}}
	_, err := resolver.ResolvePom(ctx, Coordinate{GroupId: "fixture", ArtifactId: "library", Version: "1"})
	if err != context.Canceled || backupRequests.Load() != 0 {
		t.Fatalf("cancellation continued fallback: err=%v backup=%d", err, backupRequests.Load())
	}
}
