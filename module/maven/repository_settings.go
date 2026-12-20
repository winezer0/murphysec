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
	XMLName         xml.Name                `xml:"settings"`
	LocalRepository string                  `xml:"localRepository"`
	Mirrors         []repositoryMirror      `xml:"mirrors>mirror"`
	Servers         []repositoryCredentials `xml:"servers>server"`
	Profiles        []gopom.Profile         `xml:"profiles>profile"`
	ActiveProfiles  []string                `xml:"activeProfiles>activeProfile"`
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
