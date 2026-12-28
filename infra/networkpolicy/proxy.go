package networkpolicy

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sync"

	"github.com/winezer0/processkit/proxy"
)

var (
	errInvalidProxy         = errors.New("invalid task proxy policy")
	errUnsupportedTransport = errors.New("task proxy requires an HTTP transport")
)

type proxyKey struct{}

type taskProxy struct {
	policy     proxy.Policy
	mu         sync.Mutex
	transports map[*http.Transport]*http.Transport
}

// WithProxy installs an effective task route without modifying process globals.
// The caller must invoke cleanup after all task requests and response bodies end.
// Inherit must be resolved by the caller; nil preserves inherited routing.
func WithProxy(ctx context.Context, policy *proxy.Policy) (context.Context, func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if policy == nil {
		return ctx, func() {}, nil
	}
	normalized, err := proxy.Normalize(*policy)
	if err != nil || normalized.Mode == proxy.ModeInherit {
		return nil, nil, errInvalidProxy
	}
	route := &taskProxy{policy: normalized, transports: make(map[*http.Transport]*http.Transport)}
	return context.WithValue(ctx, proxyKey{}, route), route.close, nil
}

// Client copies client options and clones its HTTP transport with task routing.
// TLS, timeouts, cookies and redirect behavior are preserved. The caller retains
// ownership of its client; WithProxy cleanup owns the cloned transports.
func Client(ctx context.Context, client *http.Client) (*http.Client, error) {
	if client == nil {
		client = http.DefaultClient
	}
	if ctx == nil {
		return client, nil
	}
	route, _ := ctx.Value(proxyKey{}).(*taskProxy)
	if route == nil {
		return client, nil
	}
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	transport, ok := base.(*http.Transport)
	if !ok {
		return nil, errUnsupportedTransport
	}
	route.mu.Lock()
	defer route.mu.Unlock()
	cloned := route.transports[transport]
	if cloned == nil {
		cloned = transport.Clone()
		switch route.policy.Mode {
		case proxy.ModeSystem:
			cloned.Proxy = http.ProxyFromEnvironment
		case proxy.ModeDirect:
			cloned.Proxy = nil
		case proxy.ModeCustom:
			address, err := url.Parse(route.policy.URL)
			if err != nil {
				return nil, errInvalidProxy
			}
			cloned.Proxy = http.ProxyURL(address)
		}
		route.transports[transport] = cloned
	}
	copy := *client
	copy.Transport = cloned
	return &copy, nil
}

func (route *taskProxy) close() {
	route.mu.Lock()
	defer route.mu.Unlock()
	for _, transport := range route.transports {
		transport.CloseIdleConnections()
	}
}
