package maven

import (
	"context"
	"net/url"
	"strings"

	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/scanerr"
)

const (
	invalidMavenRepository    = "Maven repository configuration is unsupported or unresolved"
	repositoryPolicyDisabled  = "false"
	auditPublicRepositoryURL  = "https://maven.aliyun.com/repository/public"
	auditCentralRepositoryURL = "https://repo.maven.apache.org/maven2"
)

func (f *fetcher) defaultRepositories() []gopom.Repository {
	if f.settings == nil {
		return nil
	}
	repositories := append([]gopom.Repository(nil), f.settings.repositories...)
	for _, remote := range f.settings.Remotes {
		repositories = mergeRepositories(repositories, []gopom.Repository{{ID: centralRepositoryID, URL: remote, Snapshots: gopom.RepositoryPolicy{Enabled: repositoryPolicyDisabled}}})
	}
	return repositories
}

func (f *fetcher) repositoryRemotes(ctx context.Context, coordinate Coordinate) []M2Remote {
	var remotes []M2Remote
	for _, source := range f.repositorySources(ctx, coordinate, false) {
		remotes = append(remotes, source.remote)
	}
	return remotes
}

type repositorySource struct {
	remote              M2Remote
	releases, snapshots bool
	auditFallback       bool
}

func (s repositorySource) allowedVersions(versions []string) []string {
	var result []string
	for _, version := range versions {
		snapshot := (Coordinate{Version: version}).IsSnapshotVersion()
		if snapshot && s.snapshots || !snapshot && s.releases {
			result = append(result, version)
		}
	}
	return result
}

func (f *fetcher) repositorySources(ctx context.Context, coordinate Coordinate, catalog bool) []repositorySource {
	ctx = f.repositoryContext(ctx)
	var sources []repositorySource
	for _, remote := range f.remotes {
		sources = append(sources, repositorySource{remote: remote, releases: true, snapshots: true})
	}
	repositories := append([]gopom.Repository(nil), contextRepositories(ctx)...)
	if f.settings != nil {
		repositories = mergeRepositories(f.settings.repositories, repositories)
		repositories = mergeRepositories(repositories, f.defaultRepositories())
	}
	seen := map[string]int{}
	for _, repo := range repositories {
		releases := strings.TrimSpace(repo.Releases.Enabled) != repositoryPolicyDisabled
		snapshots := strings.TrimSpace(repo.Snapshots.Enabled) != repositoryPolicyDisabled
		policy := repo.Releases
		if coordinate.IsSnapshotVersion() {
			policy = repo.Snapshots
		}
		if catalog && !releases && !snapshots || !catalog && strings.TrimSpace(policy.Enabled) == repositoryPolicyDisabled {
			continue
		}
		if f.settings != nil {
			repo = f.settings.mirrorRepository(repo)
		}
		if repo.URL == "" {
			continue
		}
		remote := f.repositoryRemote(ctx, repo)
		if remote == nil {
			continue
		}
		key := repo.ID + "\x00" + repo.URL
		if index, exists := seen[key]; exists {
			sources[index].releases = sources[index].releases || releases
			sources[index].snapshots = sources[index].snapshots || snapshots
			continue
		}
		seen[key] = len(sources)
		sources = append(sources, repositorySource{remote: remote, releases: releases, snapshots: snapshots})
	}
	if f.session != nil && f.session.policy.AuditPublicFallback && !repositoryCacheConfig(ctx).Offline && (catalog || !coordinate.IsSnapshotVersion()) {
		for _, endpoint := range []string{auditPublicRepositoryURL, auditCentralRepositoryURL} {
			u, err := url.Parse(endpoint)
			if err != nil {
				scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindInspectorFailed, Content: invalidMavenRepository})
				continue
			}
			remote := newHttpRemote(*u)
			remote.network = f.session.network
			if f.settings != nil {
				remote.proxies = f.settings.proxies
			}
			sources = append(sources, repositorySource{remote: remote, releases: true, auditFallback: true})
		}
	}
	return sources
}

func (f *fetcher) repositoryRemote(ctx context.Context, repo gopom.Repository) M2Remote {
	u, err := url.Parse(strings.TrimSpace(repo.URL))
	if err != nil || repo.ID == "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Contains(repo.URL, "${") || (repo.Layout != "" && repo.Layout != repositoryLayoutDefault) {
		// Never put URLs or credentials from untrusted POMs into diagnostics.
		scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindInspectorFailed, Content: invalidMavenRepository})
		return nil
	}
	remote := newHttpRemote(*u)
	if f.session != nil {
		remote.network = f.session.network
	}
	if f.settings != nil {
		remote.credentials = f.settings.servers[repo.ID]
		if encryptedMavenPassword(remote.credentials.Password) {
			scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindInspectorFailed, Content: unsupportedMavenPassword})
			return nil
		}
		remote.proxies = f.settings.proxies
	}
	return remote
}
