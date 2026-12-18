package maven

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vifraa/gopom"
)

func TestRootDependencyManagementOverridesTransitivePomVersion(t *testing.T) {
	const rootPom = `<project><modelVersion>4.0.0</modelVersion><groupId>example</groupId><artifactId>app</artifactId><version>1</version><dependencyManagement><dependencies><dependency><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId><version>1.2.84</version></dependency></dependencies></dependencyManagement><dependencies><dependency><groupId>example</groupId><artifactId>middle</artifactId><version>1</version></dependency></dependencies></project>`
	const middlePom = `<project><modelVersion>4.0.0</modelVersion><groupId>example</groupId><artifactId>middle</artifactId><version>1</version><dependencies><dependency><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId><version>1.2.70</version></dependency></dependencies></project>`
	const managedPom = `<project><modelVersion>4.0.0</modelVersion><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId><version>1.2.84</version></project>`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/example/middle/1/middle-1.pom":
			_, _ = fmt.Fprint(w, middlePom)
		case "/com/alibaba/fastjson/1.2.84/fastjson-1.2.84.pom":
			_, _ = fmt.Fprint(w, managedPom)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "pom.xml"), []byte(rootPom), 0o600); err != nil {
		t.Fatal(err)
	}
	localPoms, err := ReadLocalProject(context.Background(), root)
	if err != nil || len(localPoms) != 1 {
		t.Fatalf("ReadLocalProject() = %d POMs, %v", len(localPoms), err)
	}
	parsedURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	resolver := NewPomResolver(context.Background(), []M2Remote{newHttpRemote(*parsedURL)})
	resolver.addPom(localPoms[0])

	tree := BuildDepTree(context.Background(), resolver, localPoms[0].Coordinate())
	if tree == nil || len(tree.Children) != 1 || len(tree.Children[0].Children) != 1 {
		t.Fatalf("dependency tree is incomplete: %#v", tree)
	}
	got := tree.Children[0].Children[0].Coordinate
	want := (Coordinate{GroupId: "com.alibaba", ArtifactId: "fastjson", Version: "1.2.84"})
	if got != want {
		t.Fatalf("transitive fastjson = %v, want root-managed %v", got, want)
	}
}

func TestExplicitRootDependencyVersionStillWins(t *testing.T) {
	const middlePom = `<project><modelVersion>4.0.0</modelVersion><groupId>example</groupId><artifactId>middle</artifactId><version>1</version><dependencies><dependency><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId><version>1.2.70</version></dependency></dependencies></project>`
	const fastjsonPom = `<project><modelVersion>4.0.0</modelVersion><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId><version>%s</version></project>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/example/middle/1/middle-1.pom":
			_, _ = fmt.Fprint(w, middlePom)
		case "/com/alibaba/fastjson/1.2.70/fastjson-1.2.70.pom":
			_, _ = fmt.Fprintf(w, fastjsonPom, "1.2.70")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	rootPom := `<project><modelVersion>4.0.0</modelVersion><groupId>example</groupId><artifactId>app</artifactId><version>1</version><dependencyManagement><dependencies><dependency><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId><version>1.2.84</version></dependency></dependencies></dependencyManagement><dependencies><dependency><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId><version>1.2.70</version></dependency><dependency><groupId>example</groupId><artifactId>middle</artifactId><version>1</version></dependency></dependencies></project>`
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "pom.xml"), []byte(rootPom), 0o600); err != nil {
		t.Fatal(err)
	}
	localPoms, err := ReadLocalProject(context.Background(), root)
	if err != nil || len(localPoms) != 1 {
		t.Fatalf("ReadLocalProject() = %d POMs, %v", len(localPoms), err)
	}
	parsedURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	resolver := NewPomResolver(context.Background(), []M2Remote{newHttpRemote(*parsedURL)})
	resolver.addPom(localPoms[0])
	tree := BuildDepTree(context.Background(), resolver, localPoms[0].Coordinate())
	if tree == nil || len(tree.Children) != 2 || len(tree.Children[1].Children) != 1 {
		t.Fatalf("dependency tree is incomplete: %#v", tree)
	}
	if got := tree.Children[0].Version; got != "1.2.70" {
		t.Fatalf("explicit direct fastjson version = %s, want 1.2.70", got)
	}
	if got := tree.Children[1].Children[0].Version; got != "1.2.70" {
		t.Fatalf("transitive fastjson version mediated by direct declaration = %s, want 1.2.70", got)
	}
}

func TestBuildDepTreeRetainsCoordinateWhenEveryRemoteFails(t *testing.T) {
	const rootPom = `<project><modelVersion>4.0.0</modelVersion><groupId>example</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency><groupId>example</groupId><artifactId>library</artifactId><version>2</version></dependency></dependencies></project>`
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "pom.xml"), []byte(rootPom), 0o600); err != nil {
		t.Fatal(err)
	}
	localPoms, err := ReadLocalProject(context.Background(), root)
	if err != nil || len(localPoms) != 1 {
		t.Fatalf("ReadLocalProject() = %d POMs, %v", len(localPoms), err)
	}
	var requests [2]atomic.Int32
	servers := make([]*httptest.Server, 2)
	remotes := make([]M2Remote, 2)
	for index := range servers {
		index := index
		servers[index] = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests[index].Add(1)
			http.Error(w, "repository unavailable", http.StatusServiceUnavailable)
		}))
		defer servers[index].Close()
		parsedURL, err := url.Parse(servers[index].URL)
		if err != nil {
			t.Fatal(err)
		}
		remotes[index] = newHttpRemote(*parsedURL)
	}
	ctx := context.Background()
	resolver := NewPomResolver(ctx, remotes)
	resolver.addPom(localPoms[0])

	tree := BuildDepTree(ctx, resolver, localPoms[0].Coordinate())
	if tree == nil || len(tree.Children) != 1 {
		t.Fatalf("partial tree = %#v, want known direct dependency retained", tree)
	}
	if got := tree.Children[0].Coordinate; got != (Coordinate{GroupId: "example", ArtifactId: "library", Version: "2"}) {
		t.Fatalf("retained dependency = %v", got)
	}
	if len(tree.Children[0].Children) != 0 {
		t.Fatalf("unavailable POM produced descendants: %#v", tree.Children[0].Children)
	}
	if requests[0].Load() != 1 || requests[1].Load() != 1 {
		t.Fatalf("mirror requests = %d/%d, want 1/1", requests[0].Load(), requests[1].Load())
	}
}

func TestDependencyManagementKeysKeepGroupAndArtifactSeparate(t *testing.T) {
	management := newDependencyManagementMap(nil, []gopom.Dependency{
		{GroupID: "ab", ArtifactID: "c", Version: "1"},
		{GroupID: "a", ArtifactID: "bc", Version: "2"},
	})
	if got := management.GetVersionOf("ab", "c"); got != "1" {
		t.Fatalf("management version for ab:c = %q, want 1", got)
	}
	if got := management.GetVersionOf("a", "bc"); got != "2" {
		t.Fatalf("management version for a:bc = %q, want 2", got)
	}
}

func TestHTTPRemoteUsesClientFromContext(t *testing.T) {
	called := false
	client := &http.Client{Transport: roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		called = true
		if !strings.HasSuffix(request.URL.Path, "/example/artifact/1/artifact-1.pom") {
			t.Fatalf("request path = %q", request.URL.Path)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: ioNopCloser("<project/>")}, nil
	})}
	parsedURL, err := url.Parse("https://repo.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithRemoteHTTPClient(context.Background(), client)
	if _, err := newHttpRemote(*parsedURL).GetPath(ctx, "example/artifact/1/artifact-1.pom"); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("injected HTTP client was not used")
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (transport roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

type testReadCloser struct{ *strings.Reader }

func ioNopCloser(value string) testReadCloser { return testReadCloser{strings.NewReader(value)} }
func (testReadCloser) Close() error           { return nil }
