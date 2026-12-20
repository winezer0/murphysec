package maven

import (
	"context"

	"github.com/winezer0/murphysec/v3/infra/logctx"
	"go.uber.org/zap"
)

// Build output still needs POM configuration evidence; dependency-graph.json
// alone cannot establish a plugin execution, its version or exclusion settings.
func attachPackagingFacts(ctx context.Context, dir string, deps *DepsMap) {
	resolver, err := prepareResolver(ctx)
	if err != nil {
		logctx.Use(ctx).Warn(packagingUnknownNote, zap.Error(err))
		return
	}
	poms, err := ReadLocalProject(ctx, dir)
	if err != nil {
		logctx.Use(ctx).Warn(packagingUnknownNote, zap.Error(err))
		return
	}
	for _, pom := range poms {
		resolver.addPom(pom)
	}
	for coordinate, entry := range deps.m {
		pom, err := resolver.ResolvePom(ctx, coordinate)
		if err != nil {
			logctx.Use(ctx).Warn(packagingUnknownNote, zap.Error(err))
			continue
		}
		entry.pom = pom
		deps.m[coordinate] = entry
	}
}
