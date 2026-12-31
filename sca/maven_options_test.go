package sca

import (
	"context"
	"testing"

	"github.com/winezer0/murphysec/v4/infra/networkpolicy"
	"github.com/winezer0/murphysec/v4/module/maven"
	"github.com/winezer0/scago/dependencycache"
)

func TestMavenOptionsMapping(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "disabled", true: "enabled"}[enabled], func(t *testing.T) {
			options := Options{
				Offline:         true,
				DependencyCache: dependencycache.Config{Directory: t.TempDir()},
				Maven:           MavenOptions{ModuleNames: []string{"app"}, AuditPublicFallback: enabled},
			}
			ctx := withOptionsContext(context.Background(), options)
			policy := maven.RepositoryPolicyFrom(ctx)
			if policy.AuditPublicFallback != enabled || policy.DependencyCache != options.DependencyCache || !networkpolicy.Offline(ctx) {
				t.Fatalf("policy or offline mapping lost: %+v", policy)
			}
			task := newScanTask("project", options)
			options.Maven.ModuleNames[0] = "changed"
			if len(task.MavenModuleName) != 1 || task.MavenModuleName[0] != "app" {
				t.Fatalf("module selection was not copied: %v", task.MavenModuleName)
			}
		})
	}
}
