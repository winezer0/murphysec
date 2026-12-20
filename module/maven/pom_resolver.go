package maven

import (
	"context"
	"errors"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"go.uber.org/zap"
)

type PomResolver struct {
	logger        *zap.Logger
	fetcher       *fetcher
	resolvedCache *resolvedPomCache
	environment   *javaEnvironment
}

func NewPomResolver(ctx context.Context, remotes []M2Remote) *PomResolver {
	return &PomResolver{
		logger:        logctx.Use(ctx),
		fetcher:       newFetcher(remotes...),
		resolvedCache: newResolvedPomCache(),
		environment:   &javaEnvironment{},
	}
}

func (r *PomResolver) fetchPom(ctx context.Context, coordinate Coordinate) (*UnresolvedPom, error) {
	return r.fetcher.FetchPom(ctx, coordinate)
}

func (r *PomResolver) ResolvePom(ctx context.Context, coordinate Coordinate) (*Pom, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx = context.WithValue(ctx, javaEnvironmentKey{}, r.environment)
	if r.fetcher.settings != nil {
		ctx = context.WithValue(ctx, mavenProfileSettingsKey{}, &r.fetcher.settings.profiles)
	}
	key := cacheKey(ctx, coordinate)
	if pom, e := r.resolvedCache.get(key); pom != nil || e != nil {
		return pom, e
	}
	c := newResolveContext(ctx)
	c.resolver = r
	pom, err := c._resolve(ctx, coordinate)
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
