package maven

import (
	"context"
	"net/url"
	"strings"

	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/scanerr"
)

const (
	invalidMavenRepository   = "Maven repository configuration is unsupported or unresolved"
	repositoryPolicyDisabled = "false"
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
	remotes := append([]M2Remote(nil), f.remotes...)
	repositories := append([]gopom.Repository(nil), contextRepositories(ctx)...)
	if f.settings != nil {
		repositories = mergeRepositories(f.settings.repositories, repositories)
		repositories = mergeRepositories(repositories, f.defaultRepositories())
	}
	seen := map[string]bool{}
	for _, repo := range repositories {
		policy := repo.Releases
		if coordinate.IsSnapshotVersion() {
			policy = repo.Snapshots
		}
		if strings.TrimSpace(policy.Enabled) == repositoryPolicyDisabled {
			continue
		}
		if f.settings != nil {
			repo = f.settings.mirrorRepository(repo)
		}
		remote := f.repositoryRemote(ctx, repo)
		if remote != nil && !seen[repo.ID+"\x00"+repo.URL] {
			remotes = append(remotes, remote)
			seen[repo.ID+"\x00"+repo.URL] = true
		}
	}
	return remotes
}

func (f *fetcher) repositoryRemote(ctx context.Context, repo gopom.Repository) M2Remote {
	u, err := url.Parse(strings.TrimSpace(repo.URL))
	if err != nil || repo.ID == "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Contains(repo.URL, "${") || (repo.Layout != "" && repo.Layout != repositoryLayoutDefault) {
		// Never put URLs or credentials from untrusted POMs into diagnostics.
		scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindInspectorFailed, Content: invalidMavenRepository})
		return nil
	}
	remote := newHttpRemote(*u)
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
