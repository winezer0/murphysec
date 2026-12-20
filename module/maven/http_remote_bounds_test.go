package maven

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRemoteBounds(t *testing.T) {
	for _, test := range []struct {
		name      string
		size      int
		chunked   bool
		wantError bool
	}{
		{"exact", httpRemoteMaxBody, false, false},
		{"declared oversize", httpRemoteMaxBody + 1, false, true},
		{"chunked oversize", httpRemoteMaxBody + 1, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if test.chunked {
					w.(http.Flusher).Flush()
				} else {
					w.Header().Set("Content-Length", strconv.Itoa(test.size))
				}
				_, _ = w.Write([]byte(strings.Repeat("x", test.size)))
			}))
			defer server.Close()
			u, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			data, err := newHttpRemote(*u).GetPath(context.Background(), "fixture.pom")
			if test.wantError {
				if err == nil || err.Error() != remoteBodyTooLarge {
					t.Fatalf("error=%v", err)
				}
			} else if err != nil || len(data) != test.size {
				t.Fatalf("bytes=%d error=%v", len(data), err)
			}
		})
	}
}

func TestRemoteHonorsCallerDeadline(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer server.Close()
	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err = newHttpRemote(*u).GetPath(ctx, "fixture.pom")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error=%v", err)
	}
}

func TestRemoteRequestTimeoutFallsBack(t *testing.T) {
	first := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`<project><groupId>example</groupId><artifactId>lib</artifactId><version>1</version></project>`))
	}))
	defer second.Close()
	u1, err := url.Parse(first.URL)
	if err != nil {
		t.Fatal(err)
	}
	u2, err := url.Parse(second.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), httpRemoteTimeout+5*time.Second)
	defer cancel()
	pom, err := newFetcher(newHttpRemote(*u1), newHttpRemote(*u2)).FetchPom(ctx, Coordinate{GroupId: "example", ArtifactId: "lib", Version: "1"})
	if err != nil || pom == nil || ctx.Err() != nil {
		t.Fatalf("per-request timeout failed to preserve fallback: pom=%v err=%v context=%v", pom, err, ctx.Err())
	}
}
