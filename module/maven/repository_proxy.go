package maven

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const (
	unsupportedMavenPassword   = "Encrypted Maven password is unsupported; provide a plaintext or environment-based credential"
	invalidMavenProxy          = "Maven proxy configuration is unsupported or unresolved"
	defaultMavenProxyPort      = 8080
	mavenHTTPProxyProtocol     = "http"
	mavenHTTPSProxyProtocol    = "https"
	mavenSOCKSProxyProtocol    = "socks5"
	mavenSOCKSDNSProxyProtocol = "socks5h"
)

// Retain the original identity only to recognize replacement of Go's global
// transport. Caller-injected client/default transports must never be replaced.
var originalMavenHTTPTransport = http.DefaultTransport

var (
	errEncryptedMavenPassword = errors.New(unsupportedMavenPassword)
	errInvalidMavenProxy      = errors.New(invalidMavenProxy)
)

type repositoryProxy struct {
	ID            string `xml:"id"`
	Active        *bool  `xml:"active"`
	Protocol      string `xml:"protocol"`
	Host          string `xml:"host"`
	Port          *int   `xml:"port"`
	Username      string `xml:"username"`
	Password      string `xml:"password"`
	NonProxyHosts string `xml:"nonProxyHosts"`
}

func encryptedMavenPassword(value string) bool {
	value = strings.TrimSpace(value)
	return strings.HasPrefix(value, "{") && strings.HasSuffix(value, "}")
}

func (p repositoryProxy) protocol() string {
	if protocol := strings.ToLower(strings.TrimSpace(settingsValue(p.Protocol))); protocol != "" {
		return protocol
	}
	return mavenHTTPProxyProtocol
}

func (p repositoryProxy) proxyURL() (*url.URL, error) {
	host := strings.TrimSpace(settingsValue(p.Host))
	protocol := p.protocol()
	port := defaultMavenProxyPort
	if p.Port != nil {
		port = *p.Port
	}
	if strings.ContainsAny(host, "/@?#") || strings.Contains(host, "${") || port < 1 || port > 65535 {
		return nil, errInvalidMavenProxy
	}
	switch protocol {
	case mavenHTTPProxyProtocol, mavenHTTPSProxyProtocol, mavenSOCKSProxyProtocol, mavenSOCKSDNSProxyProtocol:
	default:
		return nil, errInvalidMavenProxy
	}
	u := &url.URL{Scheme: protocol, Host: net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))}
	username, password := settingsValue(p.Username), settingsValue(p.Password)
	if encryptedMavenPassword(password) {
		return nil, errEncryptedMavenPassword
	}
	if username != "" || password != "" {
		u.User = url.UserPassword(username, password)
	}
	return u, nil
}

func (p repositoryProxy) bypass(host string) bool {
	host = strings.Trim(host, "[]")
	for _, pattern := range strings.Split(settingsValue(p.NonProxyHosts), "|") {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}
		if net.ParseIP(strings.Trim(pattern, "[]")) != nil {
			pattern = strings.Trim(pattern, "[]")
		}
		// Quote all syntax except Maven's wildcard, including IPv6 brackets.
		expression := "(?i)^" + strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, ".*") + "$"
		if regexp.MustCompile(expression).MatchString(host) {
			return true
		}
	}
	return false
}

func (h *httpRemote) settingsTransport(client *http.Client) *http.Transport {
	if client.Transport != nil || http.DefaultTransport != originalMavenHTTPTransport {
		return nil
	}
	for _, proxy := range h.proxies {
		if proxy.Active != nil && !*proxy.Active || strings.TrimSpace(settingsValue(proxy.Host)) == "" {
			continue
		}
		transport, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			return nil
		}
		clone := transport.Clone()
		clone.Proxy = func(request *http.Request) (*url.URL, error) {
			if proxy.bypass(request.URL.Hostname()) {
				return nil, nil
			}
			return proxy.proxyURL()
		}
		return clone
	}
	return nil
}
