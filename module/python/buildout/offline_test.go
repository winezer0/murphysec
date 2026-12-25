package buildout

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/winezer0/murphysec/v3/infra/networkpolicy"
)

func TestOfflineRemoteConfiguration(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { requests.Add(1) }))
	defer server.Close()
	ctx := networkpolicy.WithOffline(context.Background(), true)
	for _, run := range []func() error{
		func() error { return findVersionsFile(ctx, server.URL+"/versions.cfg") },
		func() error { return NoCurrentDirectoryCfg(ctx, "/fixture", server.URL+"/versions.cfg") },
	} {
		if err := run(); !errors.Is(err, networkpolicy.ErrOffline) {
			t.Fatalf("error=%v", err)
		}
	}
	if requests.Load() != 0 {
		t.Fatalf("offline requests=%d", requests.Load())
	}
}
