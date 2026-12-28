package maven

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/winezer0/scago/dependencycache"
	"github.com/winezer0/scago/inventory"
)

func TestMetadataSessionSurvivesResolverRecreation(t *testing.T) {
	const raw = `<project><groupId>g</groupId><artifactId>a</artifactId><version>1</version></project>`
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); io.WriteString(w, raw) }))
	defer server.Close()
	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := repositoryTestContext(context.Background(), RepositoryPolicy{DependencyCache: dependencycache.Config{Directory: t.TempDir(), Refresh: true}})
	for _, jdk := range []string{"8", "21", "8"} {
		branch := WithTargetEnvironment(ctx, inventory.MavenEnvironment{JDK: jdk})
		resolver := NewPomResolver(branch, []M2Remote{newHttpRemote(*u)})
		data, err := resolver.fetcher.remotes[0].GetPath(branch, "a.pom")
		if err != nil || string(data) != raw {
			t.Fatal(string(data), err)
		}
		data[0] = '!'
	}
	if requests.Load() != 1 {
		t.Fatalf("metadata downloads=%d want=1 despite resolver recreation", requests.Load())
	}
	newTask := repositoryTestContext(context.Background(), RepositoryPolicy{})
	if _, err := newHttpRemote(*u).GetPath(newTask, "a.pom"); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 2 {
		t.Fatal("task session leaked", requests.Load())
	}
}

func TestMetadataSessionPreservesRetryAndFallback(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, "<project/>")
	}))
	defer server.Close()
	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := repositoryTestContext(context.Background(), RepositoryPolicy{})
	body, err := newHttpRemote(*u).GetPath(ctx, "a.pom")
	if err != nil || string(body) != "<project/>" || requests.Load() != 2 {
		t.Fatal(string(body), err, requests.Load())
	}
}

func TestMetadataSessionRateLimitPreservesOtherRepository(t *testing.T) {
	var primaryCalls, fallbackCalls atomic.Int32
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryCalls.Add(1)
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Retry-After", "900")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer primary.Close()
	fallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackCalls.Add(1)
		io.WriteString(w, "<project/>")
	}))
	defer fallback.Close()
	primaryURL, err := url.Parse(primary.URL)
	if err != nil {
		t.Fatal(err)
	}
	fallbackURL, err := url.Parse(fallback.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := repositoryTestContext(context.Background(), RepositoryPolicy{})
	for range 3 {
		if _, err := newHttpRemote(*primaryURL).GetPath(ctx, "a.pom"); err == nil {
			t.Fatal("rate-limited repository accepted")
		}
		body, err := newHttpRemote(*fallbackURL).GetPath(ctx, "a.pom")
		if err != nil || string(body) != "<project/>" {
			t.Fatal("other repository blocked", string(body), err)
		}
	}
	if primaryCalls.Load() != 1 || fallbackCalls.Load() != 1 {
		t.Fatal(primaryCalls.Load(), fallbackCalls.Load())
	}
}
