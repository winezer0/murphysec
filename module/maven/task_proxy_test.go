package maven

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/winezer0/murphysec/v4/infra/networkpolicy"
	"github.com/winezer0/processkit/proxy"
)

func TestTaskProxyOverridesMavenSettings(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Host != "metadata.invalid" {
			t.Errorf("host=%s", r.URL.Host)
		}
		_, _ = io.WriteString(w, "<project/>")
	}))
	defer server.Close()
	ctx, cleanup, err := networkpolicy.WithProxy(context.Background(), &proxy.Policy{Mode: proxy.ModeCustom, URL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	endpoint, _ := url.Parse("http://metadata.invalid")
	remote := newHttpRemote(*endpoint)
	port := 1
	remote.proxies = []repositoryProxy{{Host: "127.0.0.1", Port: &port}}
	body, err := remote.GetPath(ctx, "library.pom")
	if err != nil || string(body) != "<project/>" {
		t.Fatalf("body=%q error=%v", body, err)
	}
	_, err = remote.GetPath(networkpolicy.WithOffline(ctx, true), "other.pom")
	if !errors.Is(err, networkpolicy.ErrOffline) || calls.Load() != 1 {
		t.Fatalf("offline=%v calls=%d", err, calls.Load())
	}
}
