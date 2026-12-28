package maven

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"syscall"
	"testing"

	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/scanerr"
)

func TestAuditPublicFallbackKeepsPrivateFactsAndCredentials(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "disabled", true: "enabled"}[enabled], func(t *testing.T) {
			var dead, public int
			previous := http.DefaultClient
			http.DefaultClient = &http.Client{Transport: auditTestTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host == "private.invalid:8881" {
					dead++
					if user, password, _ := r.BasicAuth(); user != "private-user" || password != "private-secret" {
						t.Error("native credential routing lost")
					}
					return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
				}
				public++
				if r.Header.Get("Authorization") != "" {
					t.Error("private credentials leaked to public fallback")
				}
				status, body := http.StatusNotFound, ""
				if strings.Contains(r.URL.Path, "/library/") {
					status, body = http.StatusOK, `<project>`+fixturePom("library", "1", "")+`</project>`
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			t.Cleanup(func() { http.DefaultClient = previous })
			ctx := scanerr.WithCtx(repositoryTestContext(context.Background(), RepositoryPolicy{AuditPublicFallback: enabled}))
			resolver := NewPomResolver(ctx, nil)
			resolver.fetcher.settings = &UserConfig{
				repositories: []gopom.Repository{{ID: "private", URL: "http://private.invalid:8881/repo"}},
				servers:      map[string]repositoryCredentials{"private": {Username: "private-user", Password: "private-secret"}},
			}
			addRepositoryFixture(t, resolver, "root", `<dependencies>`+fixtureDependency("library", "1", "")+fixtureDependency("private-only", "1", "")+`</dependencies>`)
			tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
			if tree == nil || len(tree.Children) != 2 {
				t.Fatalf("known dependency facts lost: %#v", tree)
			}
			if dead != 1 {
				t.Fatalf("unreachable host retried for other artifacts: %d", dead)
			}
			if enabled != (public > 0) {
				t.Fatalf("fallback enablement=%t public requests=%d", enabled, public)
			}
			if enabled {
				pom, err := resolver.ResolvePom(ctx, Coordinate{GroupId: "fixture", ArtifactId: "library", Version: "1"})
				if err != nil || pom == nil {
					t.Fatalf("public dependency was not resolved: %v", err)
				}
			}
			warnings := scanerr.GetAll(ctx)
			found := false
			for _, warning := range warnings {
				found = found || strings.Contains(warning.Content, "fixture:private-only:1")
			}
			if !found {
				t.Fatalf("private metadata coverage gap was concealed: %v", warnings)
			}
		})
	}
}

func TestAuditPublicFallbackDoesNotAddSnapshotSources(t *testing.T) {
	ctx := repositoryTestContext(context.Background(), RepositoryPolicy{AuditPublicFallback: true})
	resolver := NewPomResolver(ctx, nil)
	if sources := resolver.fetcher.repositorySources(ctx, Coordinate{Version: "1-SNAPSHOT"}, false); len(sources) != 0 {
		t.Fatalf("release fallback used for snapshot: %d", len(sources))
	}
}

func TestAuditCatalogFallsBackOnlyWhenNativeCatalogUnavailable(t *testing.T) {
	for _, native := range []string{"unavailable", "empty", "published"} {
		t.Run(native, func(t *testing.T) {
			public := 0
			previous := http.DefaultClient
			http.DefaultClient = &http.Client{Transport: auditTestTransport(func(r *http.Request) (*http.Response, error) {
				versions := `<version>2</version><version>3-SNAPSHOT</version>`
				if r.URL.Host == "native.test" {
					if native == "unavailable" {
						return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
					}
					versions = ""
					if native == "published" {
						versions = `<version>1</version>`
					}
				} else {
					public++
				}
				body := `<metadata><versioning><versions>` + versions + `</versions></versioning></metadata>`
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			t.Cleanup(func() { http.DefaultClient = previous })
			ctx := repositoryTestContext(context.Background(), RepositoryPolicy{AuditPublicFallback: true})
			resolver := NewPomResolver(ctx, nil)
			resolver.fetcher.settings = &UserConfig{repositories: []gopom.Repository{{ID: "native", URL: "http://native.test"}}}
			selector := &versionSelector{resolver: resolver}
			catalog := selector.readVersionCatalog(ctx, Coordinate{GroupId: "fixture", ArtifactId: "library"})
			want := map[string]string{"unavailable": "2", "empty": "", "published": "1"}[native]
			if !catalog.valid || strings.Join(catalog.versions, ",") != want || (public > 0) != (native == "unavailable") {
				t.Fatalf("catalog=%+v public=%d", catalog, public)
			}
		})
	}
}

func TestFetcherUsesCanonicalCoordinateForParentAndBOMRequests(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path != "/fixture/library/1/library-1.pom" {
			t.Errorf("noncanonical path: %q", r.URL.Path)
		}
		io.WriteString(w, `<project>`+fixturePom("library", "1", "")+`</project>`)
	}))
	defer server.Close()
	endpoint, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	fetcher := newFetcher(newHttpRemote(*endpoint))
	for _, coordinate := range []Coordinate{{GroupId: " fixture ", ArtifactId: "library\n", Version: " 1"}, {GroupId: "fixture", ArtifactId: "library", Version: "1"}} {
		pom, err := fetcher.FetchPom(context.Background(), coordinate)
		if err != nil || pom == nil {
			t.Fatalf("canonical metadata unavailable: %v", err)
		}
	}
	if requests != 1 {
		t.Fatalf("canonical cache missed: %d requests", requests)
	}
}
