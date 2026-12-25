package nuget

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/winezer0/murphysec/v3/infra/networkpolicy"
)

func TestOfflineBlocksBuiltInNugetProbe(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { requests.Add(1); w.WriteHeader(http.StatusOK) }))
	defer server.Close()
	result := probeNugetSource(networkpolicy.WithOffline(context.Background(), true), server.URL)
	if !errors.Is(result.Err, networkpolicy.ErrOffline) || requests.Load() != 0 {
		t.Fatalf("result=%+v requests=%d", result, requests.Load())
	}
	result = probeNugetSource(context.Background(), server.URL)
	if !result.Reachable || result.Err != nil || requests.Load() != 1 {
		t.Fatalf("online result=%+v requests=%d", result, requests.Load())
	}
}
