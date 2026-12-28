// Package networkpolicy carries task-local restrictions for built-in requests.
// External build tools retain their own network configuration.
package networkpolicy

import (
	"context"
	"errors"
	"net/http"
)

// FlagOffline is the CLI name for disabling built-in networking.
const FlagOffline = "offline"

// ErrOffline reports a request blocked before dialing by the current task.
var ErrOffline = errors.New("offline mode blocks built-in network request")

type offlineKey struct{}

// WithOffline adds a restriction without relaxing an inherited offline policy.
func WithOffline(ctx context.Context, offline bool) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, offlineKey{}, offline || Offline(ctx))
}

// Offline reports whether this task prohibits built-in network requests.
func Offline(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	value, _ := ctx.Value(offlineKey{}).(bool)
	return value
}

// Do executes a request with the task context without mutating caller resources.
// Cache-aware callers must check their local storage before invoking Do.
// The request must be non-nil; a nil client uses http.DefaultClient. The caller
// owns and must close the returned response body, as with http.Client.Do.
func Do(ctx context.Context, client *http.Client, request *http.Request) (*http.Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if Offline(ctx) {
		return nil, ErrOffline
	}
	client, err := Client(ctx, client)
	if err != nil {
		return nil, err
	}
	return client.Do(request.WithContext(ctx))
}
