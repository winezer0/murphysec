package go_mod

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/winezer0/murphysec/v3/infra/networkpolicy"
)

func TestOfflineSkipsBuiltInGoProbe(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { requests.Add(1); w.WriteHeader(http.StatusOK) }))
	defer server.Close()
	t.Setenv("GOPROXY", server.URL)
	if checkNetworkEnvironment(networkpolicy.WithOffline(context.Background(), true)) {
		t.Fatal("offline probe reported success")
	}
	if requests.Load() != 0 {
		t.Fatal("offline probe reached network")
	}
	if !checkNetworkEnvironment(context.Background()) || requests.Load() != 1 {
		t.Fatal("online control failed")
	}
}
