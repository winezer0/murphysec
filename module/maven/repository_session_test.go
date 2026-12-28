package maven

import (
	"context"
	"testing"
)

func repositoryTestContext(ctx context.Context, policy RepositoryPolicy) context.Context {
	return WithRepositorySession(WithRepositoryPolicy(ctx, policy))
}
func TestRepositoryPolicyAndSessionLifetime(t *testing.T) {
	inputs := WithRepositoryPolicy(context.Background(), RepositoryPolicy{AuditPublicFallback: true})
	if inputs.Value(repositorySessionKey{}) != nil {
		t.Fatal("binding policy started a scan")
	}
	first := WithRepositorySession(inputs)
	branch := context.WithValue(first, mavenOfflineKey{}, true)
	if repositorySessionFrom(first) != repositorySessionFrom(branch) {
		t.Fatal("branch lost session")
	}
	second := WithRepositorySession(first)
	if repositorySessionFrom(first) == repositorySessionFrom(second) {
		t.Fatal("new scan reused session")
	}
	if !repositorySessionFrom(second).policy.AuditPublicFallback {
		t.Fatal("new scan lost policy")
	}
	if !repositoryCacheConfig(branch).Offline || repositoryCacheConfig(first).Offline {
		t.Fatal("offline scope lost")
	}
}
