package maven

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"github.com/winezer0/murphysec/v3/infra/networkpolicy"
	"github.com/winezer0/scago/dependencycache"
)

const (
	httpRemoteMaxBody       = 4 * 1024 * 1024
	httpRemoteTimeout       = 30 * time.Second
	remoteBodyTooLarge      = "Maven repository response body too large"
	repositoryRedirectLimit = "Maven repository redirect limit exceeded"
)

func newHttpRemote(baseURL url.URL) *httpRemote {
	remote := &httpRemote{baseURL: baseURL}
	if baseURL.User != nil {
		remote.credentials.Username = baseURL.User.Username()
		remote.credentials.Password, _ = baseURL.User.Password()
		remote.baseURL.User = nil
	}
	return remote
}

type httpRemote struct {
	baseURL     url.URL
	credentials repositoryCredentials
	proxies     []repositoryProxy
	network     *repositoryNetwork
}

func (h *httpRemote) GetPath(ctx context.Context, _path string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, httpRemoteTimeout)
	defer cancel()
	u := h.baseURL
	u.Path = path.Join(u.Path, _path)
	request, e := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if e != nil {
		return nil, e
	}
	if h.credentials.Username != "" || h.credentials.Password != "" {
		request.SetBasicAuth(h.credentials.Username, h.credentials.Password)
	}
	taskClient, err := networkpolicy.Client(ctx, http.DefaultClient)
	if err != nil {
		return nil, err
	}
	client := *taskClient
	transport := h.settingsTransport(&client)
	if transport != nil {
		defer transport.CloseIdleConnections()
		client.Transport = transport
	}
	if h.network != nil {
		client.Transport = h.network.transport(client.Transport)
	}
	previousRedirect := client.CheckRedirect
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if !strings.EqualFold(next.URL.Host, request.URL.Host) || next.URL.Scheme != request.URL.Scheme {
			next.Header.Del("Authorization")
			if request.Header.Get("Authorization") != "" {
				return http.ErrUseLastResponse
			}
		}
		if previousRedirect != nil {
			return previousRedirect(next, via)
		}
		if len(via) >= 10 {
			return errors.New(repositoryRedirectLimit)
		}
		return nil
	}
	// Let the cache serve local evidence before enforcing the offline miss.
	data, err := requestRepository(ctx, dependencycache.New(&client, repositoryCacheConfig(ctx)), request)
	if networkpolicy.Offline(ctx) && errors.Is(err, os.ErrNotExist) {
		return nil, networkpolicy.ErrOffline
	}
	return data, err
}

func (h *httpRemote) String() string {
	var u = h.baseURL
	// avoid credentials leak
	if u.User != nil {
		un := u.User.Username()
		if un != "" {
			un = "***"
		}
		_, po := u.User.Password()
		if po {
			u.User = url.UserPassword(un, "***")
		} else {
			u.User = url.User(un)
		}
	}
	u.User = nil // avoid credentials leak
	return "HttpFetcher[baseURL=" + u.String() + "]"
}

var _ fmt.Stringer = (*httpRemote)(nil)
var _ M2Remote = (*httpRemote)(nil)
