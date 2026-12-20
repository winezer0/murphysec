package maven

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/winezer0/murphysec/v3/scanerr"
)

const (
	httpRemoteMaxBody       = 4 * 1024 * 1024
	httpRemoteTimeout       = 10 * time.Second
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
	client := *http.DefaultClient
	transport := h.settingsTransport(&client)
	if transport != nil {
		defer transport.CloseIdleConnections()
		client.Transport = transport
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
	resp, e := client.Do(request)
	if resp != nil && resp.Body != nil {
		defer resp.Body.Close()
	}
	if e != nil {
		if errors.Is(e, errEncryptedMavenPassword) {
			scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindInspectorFailed, Content: unsupportedMavenPassword})
		} else if errors.Is(e, errInvalidMavenProxy) {
			scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindInspectorFailed, Content: invalidMavenProxy})
		}
		return nil, e
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrRemoteNoResource
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http status %d - %s", resp.StatusCode, resp.Status)
	}
	if resp.ContentLength > httpRemoteMaxBody {
		return nil, fmt.Errorf(remoteBodyTooLarge)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, httpRemoteMaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(data) > httpRemoteMaxBody {
		return nil, fmt.Errorf(remoteBodyTooLarge)
	}
	return data, nil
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
