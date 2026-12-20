package maven

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/toolver"
)

func settingsProxyRemote(t *testing.T, settings, location string) (context.Context, M2Remote) {
	t.Helper()
	home := isolatedMavenHome(t)
	path := filepath.Join(home, "settings.xml")
	writeProfilePom(t, path, `<settings>`+settings+`</settings>`)
	ctx := scanerr.WithCtx(toolver.WithConfig(context.Background(), &toolver.Config{Maven: toolver.Maven{MavenSettingPath: path}}))
	config, err := GetMvnConfig(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	f := newFetcher()
	f.settings = config
	return ctx, f.repositoryRemote(ctx, gopom.Repository{ID: "private", URL: location})
}

func proxySettingsXML(location, extra string) string {
	u, _ := url.Parse(location)
	return `<proxies><proxy><id>fixture</id><host>` + u.Hostname() + `</host><port>` + u.Port() + `</port>` + extra + `</proxy></proxies>`
}

func TestMavenSettingsProxyAuthenticatesWithoutSendingRepositoryCredentials(t *testing.T) {
	var requests atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("proxy-user:proxy-secret")) || r.Header.Get("Authorization") != "" || r.URL.Host != "repository.invalid" {
			t.Error("proxy routing or credential boundary failed")
		}
		fmt.Fprint(w, "proxy-response")
	}))
	defer proxy.Close()
	ctx, remote := settingsProxyRemote(t, proxySettingsXML(proxy.URL, `<username>proxy-user</username><password>proxy-secret</password>`), "http://repository.invalid")
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	data, err := remote.GetPath(ctx, "library.pom")
	if err != nil || string(data) != "proxy-response" || requests.Load() != 1 {
		t.Fatalf("settings proxy was not used: requests=%d err=%v", requests.Load(), err)
	}
}

func TestMavenSettingsProxyNonProxyHostsAndInactive(t *testing.T) {
	for _, extra := range []string{`<nonProxyHosts>*.invalid|127.*</nonProxyHosts>`, `<nonProxyHosts>127.*</nonProxyHosts><password>{UNUSED-ENCRYPTED-PASSWORD}</password>`, `<active>false</active>`, `<host></host>`} {
		t.Run(extra, func(t *testing.T) {
			var proxied atomic.Int32
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { proxied.Add(1); http.Error(w, "must bypass", 500) }))
			defer proxy.Close()
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "direct-response") }))
			defer origin.Close()
			ctx, remote := settingsProxyRemote(t, proxySettingsXML(proxy.URL, extra), origin.URL)
			data, err := remote.GetPath(ctx, "library.pom")
			if err != nil || string(data) != "direct-response" || proxied.Load() != 0 {
				t.Fatalf("proxy bypass failed: requests=%d err=%v", proxied.Load(), err)
			}
		})
	}
}

type mavenFixtureTransport func(*http.Request) (*http.Response, error)

func (f mavenFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMavenSettingsProxyPreservesInjectedTransport(t *testing.T) {
	for _, target := range []string{"client", "default"} {
		t.Run(target, func(t *testing.T) {
			client, transport := http.DefaultClient, http.DefaultTransport
			t.Cleanup(func() { http.DefaultClient = client; http.DefaultTransport = transport })
			injected := mavenFixtureTransport(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("injected")), Header: make(http.Header)}, nil
			})
			if target == "client" {
				http.DefaultClient = &http.Client{Transport: injected}
			} else {
				http.DefaultTransport = injected
			}
			ctx, remote := settingsProxyRemote(t, proxySettingsXML("http://127.0.0.1:1", ""), "http://repository.invalid")
			data, err := remote.GetPath(ctx, "library.pom")
			if err != nil || string(data) != "injected" {
				t.Fatalf("injected transport overridden: %v", err)
			}
		})
	}
}

func TestMavenEncryptedPasswordDoesNotBecomeHTTPAuthentication(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); fmt.Fprint(w, "unexpected") }))
	defer server.Close()
	ctx, remote := settingsProxyRemote(t, `<servers><server><id>private</id><username>reader</username><password>{ENCRYPTED-SENTINEL}</password></server></servers>`, server.URL)
	if remote != nil {
		_, _ = remote.GetPath(ctx, "library.pom")
	}
	warnings := scanerr.GetAll(ctx)
	if remote != nil || requests.Load() != 0 || len(warnings) != 1 || strings.Contains(warnings[0].Content, "ENCRYPTED-SENTINEL") {
		t.Fatalf("encrypted credential was not safely diagnosed: requests=%d warnings=%v", requests.Load(), warnings)
	}
}

func TestMavenProxyFailureNeverFallsBackToDirect(t *testing.T) {
	var requests atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1) }))
	defer origin.Close()
	for _, extra := range []string{"", `<password>{ENCRYPTED-SENTINEL}</password>`, `<protocol>unsupported</protocol>`} {
		t.Run(extra, func(t *testing.T) {
			ctx, remote := settingsProxyRemote(t, proxySettingsXML("http://127.0.0.1:1", extra), origin.URL)
			if _, err := remote.GetPath(ctx, "library.pom"); err == nil || strings.Contains(err.Error(), "ENCRYPTED-SENTINEL") {
				t.Fatalf("bad proxy accepted or leaked: %v", err)
			}
			if requests.Load() != 0 {
				t.Fatal("failed proxy bypassed via direct connection")
			}
			if extra != "" && len(scanerr.GetAll(ctx)) != 1 {
				t.Fatal("unsupported proxy was not diagnosed")
			}
		})
	}
}

func TestMavenProxyDefaultsPatternsAndMerge(t *testing.T) {
	u, err := (repositoryProxy{Host: "proxy.invalid"}).proxyURL()
	if err != nil || u.String() != "http://proxy.invalid:8080" {
		t.Fatalf("proxy defaults: %v %v", u, err)
	}
	for _, tc := range []struct {
		pattern, host string
		want          bool
	}{
		{"*.EXAMPLE.test|localhost", "sub.example.test", true},
		{"*.example.test", "example.test", false},
		{"[::1]|internal*", "::1", true},
		{"[::1]|internal*", "internal01", true},
		{"*.example.test", "external.test", false},
	} {
		if got := (repositoryProxy{NonProxyHosts: tc.pattern}).bypass(tc.host); got != tc.want {
			t.Fatalf("pattern %q host %q = %v", tc.pattern, tc.host, got)
		}
	}
	disabled := false
	merged := mergeMavenSettings(&mavenSettings{Proxies: []repositoryProxy{{ID: "shared", Active: &disabled}}}, &mavenSettings{Proxies: []repositoryProxy{{ID: "shared", Host: "must-not-inherit"}, {ID: "global", Host: "inherited"}}})
	if len(merged.Proxies) != 2 || merged.Proxies[0].Host != "" || *merged.Proxies[0].Active || merged.Proxies[1].Host != "inherited" {
		t.Fatal("proxy settings were not merged by ID")
	}
}
