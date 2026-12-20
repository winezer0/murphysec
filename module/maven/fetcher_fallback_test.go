package maven

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
)

func TestResolverRecoversAfterInFlightCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) == 1 {
			cancel()
			return
		}
		_, _ = fmt.Fprint(w, `<project><modelVersion>4.0.0</modelVersion><groupId>example</groupId><artifactId>lib</artifactId><version>1</version></project>`)
	}))
	defer server.Close()
	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	resolver := NewPomResolver(context.Background(), []M2Remote{newHttpRemote(*u)})
	coordinate := Coordinate{GroupId: "example", ArtifactId: "lib", Version: "1"}
	if _, err := resolver.ResolvePom(ctx, coordinate); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled resolve error=%v", err)
	}
	pom, err := resolver.ResolvePom(context.Background(), coordinate)
	if err != nil || pom == nil || requests.Load() != 2 {
		t.Fatalf("fresh resolve poisoned by cancellation: pom=%v err=%v requests=%d", pom, err, requests.Load())
	}
}

func TestFetcherContinuesToNextRemoteAfterFailure(t *testing.T) {
	tests := []struct {
		name             string
		firstStatus      int
		firstBody        string
		transportFailure bool
	}{
		{name: "server error", firstStatus: http.StatusServiceUnavailable},
		{name: "invalid POM", firstStatus: http.StatusOK, firstBody: "<project>"},
		{name: "transport failure", transportFailure: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var firstRequests atomic.Int32
			first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				firstRequests.Add(1)
				if tt.firstStatus != http.StatusOK {
					http.Error(w, "repository unavailable", tt.firstStatus)
					return
				}
				_, _ = fmt.Fprint(w, tt.firstBody)
			}))
			firstURL := first.URL
			if tt.transportFailure {
				first.Close()
			} else {
				defer first.Close()
			}

			var secondRequests atomic.Int32
			second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				secondRequests.Add(1)
				if r.URL.Path != "/example/artifact/1/artifact-1.pom" {
					t.Errorf("fallback request path = %q", r.URL.Path)
				}
				_, _ = fmt.Fprint(w, `<project><modelVersion>4.0.0</modelVersion><groupId>example</groupId><artifactId>artifact</artifactId><version>1</version></project>`)
			}))
			defer second.Close()

			firstParsedURL, err := url.Parse(firstURL)
			if err != nil {
				t.Fatal(err)
			}
			secondURL, err := url.Parse(second.URL)
			if err != nil {
				t.Fatal(err)
			}
			f := newFetcher(newHttpRemote(*firstParsedURL), newHttpRemote(*secondURL))
			got, err := f.FetchPom(context.Background(), Coordinate{GroupId: "example", ArtifactId: "artifact", Version: "1"})
			if err != nil {
				t.Fatalf("FetchPom() error = %v", err)
			}
			if got == nil || got.Project.GroupID != "example" || got.Project.ArtifactID != "artifact" {
				t.Fatalf("fallback POM = %#v", got)
			}
			wantFirstRequests := int32(1)
			if tt.firstStatus == http.StatusServiceUnavailable {
				wantFirstRequests = 2
			}
			if tt.transportFailure {
				wantFirstRequests = 0
			}
			if firstRequests.Load() != wantFirstRequests || secondRequests.Load() != 1 {
				t.Fatalf("repository requests = %d/%d, want %d/1", firstRequests.Load(), secondRequests.Load(), wantFirstRequests)
			}
		})
	}
}

func TestFetcherStopsRemoteFallbackOnCancellation(t *testing.T) {
	started := make(chan struct{})
	first := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	defer first.Close()
	var secondRequests atomic.Int32
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secondRequests.Add(1)
		_, _ = fmt.Fprint(w, `<project/>`)
	}))
	defer second.Close()

	firstURL, err := url.Parse(first.URL)
	if err != nil {
		t.Fatal(err)
	}
	secondURL, err := url.Parse(second.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-started
		cancel()
	}()

	_, err = newFetcher(newHttpRemote(*firstURL), newHttpRemote(*secondURL)).FetchPom(ctx, Coordinate{GroupId: "example", ArtifactId: "artifact", Version: "1"})
	if err != context.Canceled {
		t.Fatalf("FetchPom() error = %v, want context canceled", err)
	}
	if secondRequests.Load() != 0 {
		t.Fatalf("fallback repository requests = %d, want 0", secondRequests.Load())
	}
}

func TestFetcherRecoversAfterCanceledAttempt(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = fmt.Fprint(w, `<project><groupId>example</groupId><artifactId>lib</artifactId><version>1</version></project>`)
	}))
	defer server.Close()
	remoteURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	fetcher := newFetcher(newHttpRemote(*remoteURL))
	coordinate := Coordinate{GroupId: "example", ArtifactId: "lib", Version: "1"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fetcher.FetchPom(ctx, coordinate); err != context.Canceled {
		t.Fatalf("canceled fetch error=%v", err)
	}
	got, err := fetcher.FetchPom(context.Background(), coordinate)
	if err != nil || got == nil || requests.Load() != 1 {
		t.Fatalf("fresh context poisoned by canceled fetch: pom=%v err=%v requests=%d", got, err, requests.Load())
	}
}
