package networkpolicy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/winezer0/processkit/proxy"
)

func TestTaskProxyIsolation(t *testing.T) {
	for _, name := range []string{"first", "second"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				calls.Add(1)
				if request.URL.Host != "metadata.invalid" {
					t.Errorf("host=%s", request.URL.Host)
				}
				_, _ = io.WriteString(w, name)
			}))
			defer server.Close()
			ctx, cleanup, err := WithProxy(nil, &proxy.Policy{Mode: proxy.ModeCustom, URL: server.URL})
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			for range 4 {
				request, _ := http.NewRequest(http.MethodGet, "http://metadata.invalid/library", nil)
				response, err := Do(ctx, nil, request)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(response.Body)
				closeErr := response.Body.Close()
				if err != nil || closeErr != nil || string(body) != name {
					t.Fatalf("body=%q read=%v close=%v", body, err, closeErr)
				}
			}
			if calls.Load() != 4 {
				t.Fatalf("calls=%d", calls.Load())
			}
		})
	}
}

func TestTaskProxyDirectOfflineAndClientOwnership(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(http.StatusOK) }))
	defer server.Close()
	base := server.Client().Transport.(*http.Transport).Clone()
	defer base.CloseIdleConnections()
	badProxy, _ := url.Parse("http://127.0.0.1:1")
	base.Proxy = http.ProxyURL(badProxy)
	client := &http.Client{Transport: base, Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cleanup, err := WithProxy(nil, &proxy.Policy{Mode: proxy.ModeDirect})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	configured, err := Client(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	transport := configured.Transport.(*http.Transport)
	if transport == base || transport.Proxy != nil || configured.Timeout != client.Timeout || configured.CheckRedirect == nil || transport.TLSClientConfig.RootCAs != base.TLSClientConfig.RootCAs {
		t.Fatal("client settings lost or original transport reused")
	}
	if base.Proxy == nil {
		t.Fatal("caller proxy mutated")
	}
	request, _ := http.NewRequest(http.MethodGet, server.URL, nil)
	response, err := Do(ctx, client, request)
	if err != nil {
		t.Fatal(err)
	}
	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Do(WithOffline(ctx, true), client, request); !errors.Is(err, ErrOffline) {
		t.Fatalf("offline=%v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls=%d", calls.Load())
	}
	unchanged, err := Client(nil, client)
	if err != nil || unchanged != client {
		t.Fatal("nil policy changed native behavior")
	}
}

func TestTaskProxyValidation(t *testing.T) {
	for _, policy := range []proxy.Policy{{Mode: proxy.ModeInherit}, {Mode: proxy.ModeCustom, URL: "ftp://user:secret@example.test"}} {
		_, _, err := WithProxy(context.Background(), &policy)
		if !errors.Is(err, errInvalidProxy) {
			t.Fatalf("error=%v", err)
		}
	}
	ctx, cleanup, err := WithProxy(nil, nil)
	if err != nil || ctx == nil {
		t.Fatalf("nil policy error=%v", err)
	}
	cleanup()
}

func TestTaskProxySystemAndInheritedRoutes(t *testing.T) {
	request, _ := http.NewRequest(http.MethodGet, "http://metadata.invalid/library", nil)
	ctx, cleanup, err := WithProxy(nil, &proxy.Policy{Mode: proxy.ModeSystem})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	inherited, noCleanup, err := WithProxy(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer noCleanup()
	client, err := Client(inherited, nil)
	if err != nil {
		t.Fatal(err)
	}
	actual, actualErr := client.Transport.(*http.Transport).Proxy(request)
	want, wantErr := http.ProxyFromEnvironment(request)
	if actualErr != wantErr || (actual == nil) != (want == nil) || actual != nil && actual.String() != want.String() {
		t.Fatal("system route differs from service environment")
	}
}
