package maven

import (
	"context"
	"encoding/xml"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/vifraa/gopom"
)

const (
	centralRepositoryID     = "central"
	mirrorExternal          = "external:*"
	mirrorExternalHTTP      = "external:http:*"
	repositoryLayoutDefault = "default"
)

type repositoryMirror struct {
	ID       string `xml:"id"`
	URL      string `xml:"url"`
	MirrorOf string `xml:"mirrorOf"`
}

type repositoryCredentials struct {
	ID       string `xml:"id"`
	Username string `xml:"username"`
	Password string `xml:"password"`
}

type mavenSettings struct {
	Offline            *bool                   `xml:"offline"`
	XMLName            xml.Name                `xml:"settings"`
	LocalRepository    string                  `xml:"localRepository"`
	Mirrors            []repositoryMirror      `xml:"mirrors>mirror"`
	Servers            []repositoryCredentials `xml:"servers>server"`
	Profiles           []gopom.Profile         `xml:"profiles>profile"`
	ActiveProfiles     []string                `xml:"activeProfiles>activeProfile"`
	Proxies            []repositoryProxy       `xml:"proxies>proxy"`
	Repositories       []gopom.Repository      `xml:"repositories>repository"`
	PluginRepositories []gopom.Repository      `xml:"pluginRepositories>pluginRepository"`
}

// Maven settings entries are overridden as whole objects by ID. Do not retain
// a global password when a user server with the same ID omits its password.
func mergeSettingsEntries[T any](user, global []T, id func(T) string) []T {
	entries := append([]T(nil), user...)
	seen := map[string]bool{}
	for _, entry := range user {
		seen[id(entry)] = true
	}
	for _, entry := range global {
		if key := id(entry); !seen[key] {
			entries = append(entries, entry)
			seen[key] = true
		}
	}
	return entries
}

func mergeMavenSettings(user, global *mavenSettings) *mavenSettings {
	if user == nil {
		return global
	}
	if global == nil {
		return user
	}
	merged := *user
	if merged.Offline == nil {
		merged.Offline = global.Offline
	}
	if merged.LocalRepository == "" {
		merged.LocalRepository = global.LocalRepository
	}
	merged.Mirrors = mergeSettingsEntries(user.Mirrors, global.Mirrors, func(v repositoryMirror) string { return v.ID })
	merged.Servers = mergeSettingsEntries(user.Servers, global.Servers, func(v repositoryCredentials) string { return v.ID })
	merged.Profiles = mergeSettingsEntries(user.Profiles, global.Profiles, func(v gopom.Profile) string { return v.ID })
	merged.ActiveProfiles = mergeSettingsEntries(user.ActiveProfiles, global.ActiveProfiles, func(v string) string { return v })
	merged.Proxies = mergeSettingsEntries(user.Proxies, global.Proxies, func(v repositoryProxy) string { return v.ID })
	merged.Repositories = mergeSettingsEntries(user.Repositories, global.Repositories, func(v gopom.Repository) string { return v.ID })
	merged.PluginRepositories = mergeSettingsEntries(user.PluginRepositories, global.PluginRepositories, func(v gopom.Repository) string { return v.ID })
	return &merged
}

func settingsValue(value string) string {
	value = strings.ReplaceAll(value, "${user.home}", mustUserHome())
	return os.Expand(value, func(key string) string {
		if strings.HasPrefix(key, "env.") {
			return os.Getenv(strings.TrimPrefix(key, "env."))
		}
		return "${" + key + "}"
	})
}

func (u *UserConfig) configureRepositories(ctx context.Context, settings *mavenSettings) {
	u.repositories = append([]gopom.Repository(nil), settings.Repositories...)
	u.proxies = append([]repositoryProxy(nil), settings.Proxies...)
	u.mirrors = append([]repositoryMirror(nil), settings.Mirrors...)
	u.servers = map[string]repositoryCredentials{}
	for _, server := range settings.Servers {
		server.Username = settingsValue(server.Username)
		server.Password = settingsValue(server.Password)
		u.servers[server.ID] = server
	}
	u.profiles.activeProfiles = append([]string(nil), settings.ActiveProfiles...)
	ctx = context.WithValue(ctx, mavenProfileSettingsKey{}, &u.profiles)
	args := mavenProfileArgs(ctx)
	active := selectMavenProfiles(ctx, &gopom.Project{Profiles: settings.Profiles}, "", args)
	properties := newProperties()
	for _, profile := range active {
		properties.PutMap(profile.Properties.Entries)
		u.repositories = mergeRepositories(profile.Repositories, u.repositories)
	}
	u.profiles.properties = map[string]string{}
	for key, value := range properties.m {
		u.profiles.properties[key] = value
	}
	_, _, userProperties := parseMavenProfileArgs(args)
	properties.PutMap(userProperties)
	for i := range u.repositories {
		u.repositories[i].URL = settingsValue(properties.Resolve(u.repositories[i].URL))
	}
}

func repositoryExternal(repo gopom.Repository, httpOnly bool) bool {
	u, err := url.Parse(repo.URL)
	if err != nil || u.Host == "" || u.Scheme == "file" {
		return false
	}
	if httpOnly && u.Scheme != "http" {
		return false
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	return !strings.EqualFold(host, "localhost") && !(ip != nil && ip.IsLoopback())
}

func mirrorMatches(pattern string, repo gopom.Repository) bool {
	matched := false
	for _, item := range strings.Split(pattern, ",") {
		item = strings.TrimSpace(item)
		if item == "!"+repo.ID {
			return false
		}
		switch item {
		case repo.ID, "*":
			matched = true
		case mirrorExternal:
			matched = matched || repositoryExternal(repo, false)
		case mirrorExternalHTTP:
			matched = matched || repositoryExternal(repo, true)
		}
	}
	return matched
}

func (u *UserConfig) mirrorRepository(repo gopom.Repository) gopom.Repository {
	// Exact repository-ID matches have precedence over wildcard patterns.
	for _, mirror := range u.mirrors {
		if strings.TrimSpace(mirror.MirrorOf) == repo.ID {
			repo.ID = mirror.ID
			repo.URL = settingsValue(mirror.URL)
			return repo
		}
	}
	for _, mirror := range u.mirrors {
		if mirrorMatches(mirror.MirrorOf, repo) {
			repo.ID = mirror.ID
			repo.URL = settingsValue(mirror.URL)
			return repo
		}
	}
	return repo
}
