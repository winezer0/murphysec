package maven

import (
	"context"
	"errors"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/scanerr"
	"go.uber.org/zap"
)

type PomResolver struct {
	logger        *zap.Logger
	fetcher       *fetcher
	resolvedCache *resolvedPomCache
	environment   *javaEnvironment
	modelCatalogs map[pomCacheKey]versionCatalog
	sourcePoms    map[string]*UnresolvedPom
}

func NewPomResolver(ctx context.Context, remotes []M2Remote) *PomResolver {
	resolver := &PomResolver{
		logger:        logctx.Use(ctx),
		fetcher:       newFetcher(remotes...),
		resolvedCache: newResolvedPomCache(),
		environment:   &javaEnvironment{},
		modelCatalogs: map[pomCacheKey]versionCatalog{},
		sourcePoms:    map[string]*UnresolvedPom{},
	}
	resolver.fetcher.session = repositorySessionFrom(ctx)
	for index, remote := range resolver.fetcher.remotes {
		if configured, ok := remote.(*httpRemote); ok {
			owned := *configured
			owned.network = resolver.fetcher.session.network
			resolver.fetcher.remotes[index] = &owned
		}
	}
	return resolver
}

func (r *PomResolver) fetchPom(ctx context.Context, coordinate Coordinate) (*UnresolvedPom, error) {
	return r.fetcher.FetchPom(ctx, coordinate)
}

func (r *PomResolver) resolutionContext(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx = context.WithValue(ctx, javaEnvironmentKey{}, r.environment)
	if r.fetcher.settings != nil {
		ctx = context.WithValue(ctx, mavenProfileSettingsKey{}, &r.fetcher.settings.profiles)
		ctx = context.WithValue(ctx, mavenSemanticsKey{}, r.fetcher.settings.semantics)
	}
	return ctx
}

func (r *PomResolver) ResolvePom(ctx context.Context, coordinate Coordinate) (*Pom, error) {
	ctx = r.resolutionContext(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key := cacheKey(ctx, coordinate)
	if pom, e := r.resolvedCache.get(key); pom != nil || e != nil {
		return pom, e
	}
	c := newResolveContext(ctx)
	c.resolver = r
	modelContext := scanerr.WithCtx(ctx)
	pom, err := c._resolve(modelContext, coordinate)
	warnings := scanerr.GetAll(modelContext)
	for _, warning := range warnings {
		warning.Attached = true
		scanerr.Add(ctx, warning)
	}
	if pom != nil {
		pom.diagnostics = warnings
	}
	if err != nil {
		if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			r.resolvedCache.storeErr(key, err)
		}
	} else {
		r.resolvedCache.storePom(key, pom)
	}
	return pom, err
}

func (r *PomResolver) addPom(module *UnresolvedPom) {
	r.fetcher.projects[module.Coordinate()] = module
}
