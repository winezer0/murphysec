package maven

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/scanerr"
)

func TestMavenMirrorSelection(t *testing.T) {
	for _, tc := range []struct {
		pattern, id, location string
		want                  bool
	}{
		{"*", "private", "https://private.invalid", true},
		{"*,!private", "private", "https://private.invalid", false},
		{"external:*", "private", "https://private.invalid", true},
		{"external:*", "private", "http://127.0.0.1:1234", false},
		{"external:http:*", "private", "https://private.invalid", false},
		{"external:http:*", "private", "http://private.invalid", true},
		{"central", "private", "https://private.invalid", false},
	} {
		t.Run(tc.pattern+tc.location, func(t *testing.T) {
			settings := &UserConfig{mirrors: []repositoryMirror{{ID: "matched", URL: "https://mirror.invalid", MirrorOf: tc.pattern}}}
			if got := settings.mirrorRepository(gopom.Repository{ID: tc.id, URL: tc.location}).ID == "matched"; got != tc.want {
				t.Fatalf("match=%v want=%v", got, tc.want)
			}
		})
	}
	settings := &UserConfig{mirrors: []repositoryMirror{{ID: "wildcard", URL: "https://wildcard.invalid", MirrorOf: "*"}, {ID: "exact", URL: "https://exact.invalid", MirrorOf: "private"}}}
	if got := settings.mirrorRepository(gopom.Repository{ID: "private", URL: "https://origin.invalid"}); got.ID != "exact" {
		t.Fatalf("exact mirror lost precedence: %+v", got)
	}
}

func TestMavenMirrorUsesOnlyMirrorCredentials(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, _ := r.BasicAuth()
		if user != "mirror-user" || password != "mirror-password" {
			t.Errorf("wrong credential routing")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		requests.Add(1)
		_, _ = w.Write([]byte(`<project>` + fixturePom("library", "1", "") + `</project>`))
	}))
	defer server.Close()
	resolver := NewPomResolver(context.Background(), nil)
	resolver.fetcher.settings = &UserConfig{mirrors: []repositoryMirror{{ID: "mirror", URL: server.URL, MirrorOf: "private"}}, servers: map[string]repositoryCredentials{"private": {Username: "origin-user", Password: "origin-password"}, "mirror": {Username: "mirror-user", Password: "mirror-password"}}}
	ctx := withRepositories(context.Background(), []gopom.Repository{{ID: "private", URL: "https://origin.invalid"}})
	if _, err := resolver.ResolvePom(ctx, Coordinate{GroupId: "fixture", ArtifactId: "library", Version: "1"}); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 {
		t.Fatalf("requests=%d", requests.Load())
	}
}

func TestMavenBlockedMirrorRemovesNativeRoute(t *testing.T) {
	resolver := NewPomResolver(context.Background(), nil)
	resolver.fetcher.settings = &UserConfig{mirrors: []repositoryMirror{{ID: "blocked", URL: "https://blocked.invalid", MirrorOf: "*", Blocked: true}}}
	ctx := withRepositories(context.Background(), []gopom.Repository{{ID: "private", URL: "https://private.invalid"}})
	if sources := resolver.fetcher.repositorySources(ctx, Coordinate{Version: "1"}, false); len(sources) != 0 {
		t.Fatal("blocked mirror retained a native repository route")
	}
}

func TestMavenCredentialsDoNotFollowCrossOriginRedirect(t *testing.T) {
	var received atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received.Add(1); w.WriteHeader(http.StatusOK) }))
	defer destination.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, destination.URL, http.StatusFound) }))
	defer origin.Close()
	u, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	remote := newHttpRemote(*u)
	remote.credentials = repositoryCredentials{Username: "reader", Password: "secret"}
	if _, err := remote.GetPath(context.Background(), "library.pom"); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("redirect error=%v", err)
	}
	if received.Load() != 0 {
		t.Fatal("authenticated request followed a cross-origin redirect")
	}
	if strings.Contains(remote.String(), "secret") {
		t.Fatal("credentials leaked in remote description")
	}
}

func TestMavenRepositoryFailureRetainsKnownComponent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer server.Close()
	ctx := scanerr.WithCtx(context.Background())
	resolver := NewPomResolver(ctx, nil)
	addRepositoryFixture(t, resolver, "root", repositoryXML("private", server.URL)+`<dependencies>`+fixtureDependency("library", "1", "")+`</dependencies>`)
	tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	if len(tree.Children) != 1 || tree.Children[0].ArtifactId != "library" || len(tree.Children[0].Children) != 0 {
		t.Fatalf("known component removed or descendants invented: %+v", tree)
	}
	found := false
	for _, diagnostic := range scanerr.GetAll(ctx) {
		found = found || diagnostic.Content == "Maven POM metadata unavailable: fixture:library:1"
	}
	if !found {
		t.Fatal("coverage gap was hidden")
	}
}

func TestMavenRepositoryReleaseSnapshotPolicies(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); http.NotFound(w, r) }))
	defer server.Close()
	resolver := NewPomResolver(context.Background(), nil)
	for _, version := range []string{"1", "1-SNAPSHOT"} {
		repo := gopom.Repository{ID: "disabled", URL: server.URL, Releases: gopom.RepositoryPolicy{Enabled: "false"}, Snapshots: gopom.RepositoryPolicy{Enabled: "false"}}
		ctx := withRepositories(context.Background(), []gopom.Repository{repo})
		if _, err := resolver.ResolvePom(ctx, Coordinate{GroupId: "fixture", ArtifactId: "library", Version: version}); err == nil {
			t.Fatal("disabled repository succeeded")
		}
	}
	if requests.Load() != 0 {
		t.Fatal("disabled repository was contacted")
	}
}
