package maven

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/winezer0/murphysec/v3/infra/logctx"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

type retryTestTransport func(*http.Request) (*http.Response, error)

func (f retryTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type retryTestTimeout struct{}

func (retryTestTimeout) Error() string   { return "net/http: TLS handshake timeout" }
func (retryTestTimeout) Timeout() bool   { return true }
func (retryTestTimeout) Temporary() bool { return true }

func TestRepositoryRetryStatuses(t *testing.T) {
	for _, status := range []int{408, 429, 502, 503, 504, 401, 403, 404, 500} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if calls == 1 {
					w.WriteHeader(status)
					return
				}
				_, _ = w.Write([]byte("<project/>"))
			}))
			defer server.Close()
			u, _ := url.Parse(server.URL)
			data, err := newHttpRemote(*u).GetPath(context.Background(), "fixture.pom")
			if retryableRepositoryStatus(status) {
				if calls != 2 || err != nil || string(data) != "<project/>" {
					t.Fatalf("calls=%d data=%s error=%v", calls, data, err)
				}
			} else if calls != 1 || err == nil {
				t.Fatalf("calls=%d error=%v", calls, err)
			}
		})
	}
}

func TestRepositoryRetryTransportErrors(t *testing.T) {
	for _, test := range []struct {
		name     string
		err      error
		attempts int
	}{
		{"TLS timeout", retryTestTimeout{}, 2},
		{"truncated body", io.ErrUnexpectedEOF, 2},
		{"certificate", x509.UnknownAuthorityError{}, 1},
		{"canceled", context.Canceled, 1},
		{"ordinary error", errors.New("invalid request"), 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			original := http.DefaultClient
			t.Cleanup(func() { http.DefaultClient = original })
			http.DefaultClient = &http.Client{Transport: retryTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if calls == 1 {
					return nil, test.err
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok")), Header: make(http.Header)}, nil
			})}
			u, _ := url.Parse("https://example.invalid")
			data, err := newHttpRemote(*u).GetPath(context.Background(), "fixture.pom")
			if calls != test.attempts {
				t.Fatalf("calls=%d want=%d", calls, test.attempts)
			}
			if test.attempts == 2 && (err != nil || string(data) != "ok") {
				t.Fatalf("data=%s err=%v", data, err)
			}
			if test.attempts == 1 && err == nil {
				t.Fatal("missing error")
			}
		})
	}
}

func TestRepositoryRetryBudgetAndCancel(t *testing.T) {
	for _, cancelWait := range []bool{false, true} {
		t.Run(map[bool]string{false: "retry after exceeds budget", true: "cancel during wait"}[cancelWait], func(t *testing.T) {
			var calls atomic.Int32
			seen := make(chan struct{}, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Retry-After", "60")
				if cancelWait {
					w.Header().Set("Retry-After", "1")
				}
				w.WriteHeader(503)
				seen <- struct{}{}
			}))
			defer server.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if cancelWait {
				go func() { <-seen; time.Sleep(30 * time.Millisecond); cancel() }()
			}
			u, _ := url.Parse(server.URL)
			start := time.Now()
			_, err := newHttpRemote(*u).GetPath(ctx, "fixture.pom")
			if err == nil || calls.Load() != 1 || time.Since(start) > time.Second {
				t.Fatalf("calls=%d elapsed=%s err=%v", calls.Load(), time.Since(start), err)
			}
			if cancelWait && !errors.Is(err, context.Canceled) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestRepositoryTimingRedactsEndpoint(t *testing.T) {
	core, logs := observer.New(zap.DebugLevel)
	ctx := logctx.With(context.Background(), zap.New(core))
	original := http.DefaultClient
	t.Cleanup(func() { http.DefaultClient = original })
	http.DefaultClient = &http.Client{Transport: retryTestTransport(func(r *http.Request) (*http.Response, error) { return nil, errors.New("secret-error") })}
	u, _ := url.Parse("https://user:password@example.invalid/repository?secret=query#fragment")
	_, _ = newHttpRemote(*u).GetPath(ctx, "fixture.pom")
	entries := logs.All()
	if len(entries) != 1 {
		t.Fatalf("logs=%v", entries)
	}
	message := entries[0].Message
	for _, secret := range []string{"password", "user:", "secret=query", "fragment", "secret-error"} {
		if strings.Contains(message, secret) {
			t.Fatalf("leaked %s: %s", secret, message)
		}
	}
	for _, field := range []string{"total=", "connection_wait=", "dns=", "tcp=", "tls=", "first_byte=", "read="} {
		if !strings.Contains(message, field) {
			t.Fatalf("missing %s: %s", field, message)
		}
	}
}

func TestRepositoryRetryLimitAndTruncatedBody(t *testing.T) {
	for _, truncated := range []bool{false, true} {
		t.Run(map[bool]string{false: "persistent failure stops at two", true: "truncated response is recovered"}[truncated], func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if !truncated {
					w.WriteHeader(503)
					return
				}
				if calls == 1 {
					w.Header().Set("Content-Length", "20")
					_, _ = w.Write([]byte("short"))
					return
				}
				_, _ = w.Write([]byte("recovered"))
			}))
			defer server.Close()
			u, _ := url.Parse(server.URL)
			data, err := newHttpRemote(*u).GetPath(context.Background(), "fixture.pom")
			if calls != 2 {
				t.Fatalf("calls=%d", calls)
			}
			if truncated && (err != nil || string(data) != "recovered") {
				t.Fatalf("data=%s err=%v", data, err)
			}
			if !truncated && err == nil {
				t.Fatal("missing failure")
			}
		})
	}
}

func TestRepositoryRealTLSTimingAndCertificate(t *testing.T) {
	core, logs := observer.New(zap.DebugLevel)
	ctx := logctx.With(context.Background(), zap.New(core))
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer server.Close()
	original := http.DefaultClient
	t.Cleanup(func() { http.DefaultClient = original })
	http.DefaultClient = server.Client()
	u, _ := url.Parse(server.URL)
	data, err := newHttpRemote(*u).GetPath(ctx, "fixture.pom")
	if err != nil || string(data) != "ok" {
		t.Fatalf("data=%s err=%v", data, err)
	}
	if logs.Len() != 1 || strings.Contains(logs.All()[0].Message, "tls=0s") {
		t.Fatalf("TLS stage not captured: %v", logs.All())
	}
	logs.TakeAll()
	http.DefaultClient = &http.Client{}
	_, err = newHttpRemote(*u).GetPath(ctx, "fixture.pom")
	if err == nil || logs.Len() != 1 || !strings.Contains(logs.All()[0].Message, repositoryKindCertificate) {
		t.Fatalf("certificate rejection err=%v logs=%v", err, logs.All())
	}
}
