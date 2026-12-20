package maven

import (
	"context"
	"crypto/sha256"

	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/toolver"
)

type repositoryContextKey struct{}

// Repository order and policies are part of POM resolution identity. A failed
// lookup in one module must not hide the same coordinate in another module.
type pomCacheKey struct {
	Coordinate
	repositories [sha256.Size]byte
}

func contextRepositories(ctx context.Context) []gopom.Repository {
	if ctx == nil {
		return nil
	}
	repositories, _ := ctx.Value(repositoryContextKey{}).([]gopom.Repository)
	return repositories
}

func withRepositories(ctx context.Context, repositories []gopom.Repository) context.Context {
	return context.WithValue(ctx, repositoryContextKey{}, mergeRepositories(contextRepositories(ctx), repositories))
}

// Earlier entries win: the requesting project/path precedes library POMs,
// while a child's declarations precede its parent's declarations.
func mergeRepositories(first, next []gopom.Repository) []gopom.Repository {
	result := append([]gopom.Repository(nil), first...)
	ids := map[string]bool{}
	for _, repo := range first {
		ids[repo.ID] = true
	}
	for _, repo := range next {
		if !ids[repo.ID] {
			result = append(result, repo)
			ids[repo.ID] = true
		}
	}
	return result
}

func cacheKey(ctx context.Context, coordinate Coordinate) pomCacheKey {
	// NUL cannot occur in XML values. Keep field boundaries explicit so URL,
	// ID, layout and release/SNAPSHOT policy differences cannot share a key.
	var encoded []byte
	for _, repo := range contextRepositories(ctx) {
		for _, value := range []string{repo.ID, repo.URL, repo.Layout, repo.Releases.Enabled, repo.Snapshots.Enabled} {
			encoded = append(encoded, value...)
			encoded = append(encoded, 0)
		}
	}
	return pomCacheKey{Coordinate: coordinate, repositories: sha256.Sum256(encoded)}
}

func declaredRepositories(ctx context.Context, pom *UnresolvedPom, props *properties) []gopom.Repository {
	hasRepositories := len(pom.Project.Repositories) > 0
	for _, profile := range pom.Project.Profiles {
		hasRepositories = hasRepositories || len(profile.Repositories) > 0
	}
	if !hasRepositories {
		return nil
	}
	profiles := activeMavenProfiles(ctx, pom.Project, pom.Path)
	local := newProperties()
	local.PutMap(pom.Project.Properties.Entries)
	repositories := append([]gopom.Repository(nil), pom.Project.Repositories...)
	for _, profile := range profiles {
		local.PutMap(profile.Properties.Entries)
		repositories = mergeRepositories(profile.Repositories, repositories)
	}
	local.PutMap(props.m)
	config := toolver.Get(ctx).Maven
	args := append(append([]string(nil), config.AdditionalPrependArgs...), config.AdditionalArgs...)
	_, _, userProperties := parseMavenProfileArgs(args)
	local.PutMap(userProperties)
	for i := range repositories {
		repositories[i].URL = settingsValue(local.Resolve(repositories[i].URL))
		repositories[i].ID = local.Resolve(repositories[i].ID)
		repositories[i].Releases.Enabled = local.Resolve(repositories[i].Releases.Enabled)
		repositories[i].Snapshots.Enabled = local.Resolve(repositories[i].Snapshots.Enabled)
	}
	return repositories
}
