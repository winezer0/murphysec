package networkpolicy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestTaskNetworkIsolation(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(http.StatusOK) }))
	t.Cleanup(server.Close)
	for _, offline := range []bool{false, true} {
		name := "online"
		if offline {
			name = "offline"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := WithOffline(context.Background(), offline)
			req, err := http.NewRequest(http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			response, err := Do(ctx, server.Client(), req)
			if response != nil {
				if closeErr := response.Body.Close(); closeErr != nil {
					t.Fatal(closeErr)
				}
			}
			if errors.Is(err, ErrOffline) != offline || !offline && err != nil {
				t.Fatalf("offline=%t err=%v", offline, err)
			}
		})
	}
	t.Cleanup(func() {
		if calls.Load() != 1 {
			t.Fatalf("network requests=%d", calls.Load())
		}
	})
}

func TestInheritedPolicyAndCancellation(t *testing.T) {
	if !Offline(WithOffline(WithOffline(nil, true), false)) {
		t.Fatal("nested policy relaxed offline")
	}
	if Offline(nil) {
		t.Fatal("nil context became offline")
	}
	ctx, cancel := context.WithCancel(WithOffline(nil, true))
	cancel()
	if _, err := Do(ctx, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation=%v", err)
	}
}
