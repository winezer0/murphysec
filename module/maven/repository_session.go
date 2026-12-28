package maven

import (
	"context"

	"github.com/winezer0/murphysec/v3/infra/networkpolicy"
	"github.com/winezer0/scago/dependencycache"
)

// RepositoryPolicy controls audit-only routes independently of Maven build settings.
// Public fallback is opt-in and never forwards native repository credentials.
type RepositoryPolicy struct {
	DependencyCache     dependencycache.Config
	AuditPublicFallback bool
}

type repositoryPolicyKey struct{}
type repositorySessionKey struct{}
type mavenOfflineKey struct{}
type repositorySession struct {
	policy  RepositoryPolicy
	network *repositoryNetwork
}

// RepositoryPolicyFrom returns this context's immutable audit routing policy.
func RepositoryPolicyFrom(ctx context.Context) RepositoryPolicy {
	if ctx != nil {
		if policy, ok := ctx.Value(repositoryPolicyKey{}).(RepositoryPolicy); ok {
			return policy
		}
	}
	return RepositoryPolicy{}
}

// WithRepositoryPolicy binds immutable routing inputs without starting a scan.
func WithRepositoryPolicy(ctx context.Context, policy RepositoryPolicy) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, repositoryPolicyKey{}, policy)
}

// WithRepositorySession starts fresh connection and metadata state for one scan.
// Reuse the returned context across Maven roots and target environments.
func WithRepositorySession(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx = dependencycache.WithSession(ctx)
	return context.WithValue(ctx, repositorySessionKey{}, &repositorySession{
		policy:  RepositoryPolicyFrom(ctx),
		network: &repositoryNetwork{hosts: map[string]*repositoryHost{}},
	})
}

func repositorySessionFrom(ctx context.Context) *repositorySession {
	if ctx != nil {
		if session, ok := ctx.Value(repositorySessionKey{}).(*repositorySession); ok {
			return session
		}
	}
	return &repositorySession{policy: RepositoryPolicyFrom(ctx), network: &repositoryNetwork{hosts: map[string]*repositoryHost{}}}
}

func repositoryCacheConfig(ctx context.Context) dependencycache.Config {
	config := RepositoryPolicyFrom(ctx).DependencyCache
	if ctx != nil {
		offline, _ := ctx.Value(mavenOfflineKey{}).(bool)
		config.Offline = config.Offline || offline
	}
	config.Offline = config.Offline || networkpolicy.Offline(ctx)
	return config
}

func (f *fetcher) repositoryContext(ctx context.Context) context.Context {
	if f.settings != nil && f.settings.offline {
		return context.WithValue(ctx, mavenOfflineKey{}, true)
	}
	return ctx
}
