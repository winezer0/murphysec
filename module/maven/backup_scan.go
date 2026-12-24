package maven

import (
	"context"
	"fmt"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/scago/inventory"
	"github.com/winezer0/scago/versionaudit/mavenversion"
	"go.uber.org/zap"
	"path/filepath"
)

func BackupResolve(ctx context.Context, projectDir string) (*DepsMap, error) {
	if target, ok := ctx.Value(targetEnvironmentKey{}).(inventory.MavenEnvironment); ok && (target.JDK != "" || target.JDKPolicy != "") && mavenversion.ScenarioFrom(ctx) == nil {
		return resolveTargetScenarios(ctx, projectDir, target)
	}
	return backupResolve(ctx, projectDir)
}

func backupResolve(ctx context.Context, projectDir string) (*DepsMap, error) {
	projectDir, err := filepath.Abs(projectDir)
	if err != nil {
		return nil, err
	}
	var rs = newDepsMap()
	var logger = logctx.Use(ctx)
	logger.Sugar().Infof("Backup scan: %s", projectDir)
	resolver, e := prepareResolver(ctx, projectDir)
	if e != nil {
		return nil, e
	}
	ctx = resolver.resolutionContext(ctx)
	poms, e := resolver.readSourceProjects(ctx, projectDir)
	if e != nil {
		return nil, e
	}
	logger.Sugar().Infof("Found %d pom file", len(poms))
	for _, pom := range poms {
		logger.Sugar().Infof("Build dependency tree: %s", pom.Coordinate())
		tree := buildProjectDepTree(ctx, resolver, pom)
		relPath, e := filepath.Rel(projectDir, pom.Path)
		if e != nil {
			logger.Warn("Calculate relative-path failed", zap.Error(e), zap.Any("path", pom.Path))
		}
		rs.put(tree.Coordinate, tree.Children, relPath)
		key := moduleIdentity{tree.Coordinate, relPath}
		entry := rs.m[key]
		entry.declarations = tree.UnpropagatedDeclarations
		rs.m[key] = entry
	}
	return rs, nil
}

const invalidProjectVersion = "Maven project version is not a constant: %s; dependency facts are retained without a resolved project version"

func buildProjectDepTree(ctx context.Context, resolver *PomResolver, source *UnresolvedPom) *Dependency {
	ctx = resolver.resolutionContext(ctx)
	resolution := newResolveContext(ctx)
	resolution.resolver = resolver
	project := resolution.resolveRawModel(ctx, source)
	// Project model gaps affect the module itself; they cannot be suppressed by
	// finding the same inherited POM only on an excluded dependency path.
	for _, warning := range project.diagnostics {
		warning.Attached = false
		scanerr.Add(ctx, warning)
	}
	if project.Version == "" || project.Coordinate.IsBad() {
		scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenModelUnsupported, Content: fmt.Sprintf(invalidProjectVersion, source.Coordinate())})
		project.Version = ""
	}
	mediation := &dependencyMediation{
		versionSelector: &versionSelector{ctx: ctx, resolver: resolver, catalogs: map[pomCacheKey]versionCatalog{}},
		project:         project,
	}
	return mediation.resolve(project.Coordinate)
}

func prepareResolver(ctx context.Context, projectDir string) (*PomResolver, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	logger := logctx.Use(ctx)
	userConfig, e := GetMvnConfig(ctx, projectDir)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if userConfig == nil {
		return nil, e
	}
	if e != nil {
		scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenSettingsResolution, Content: e.Error()})
	}
	logger.Sugar().Infof("User maven config: %s", userConfig.String())
	var remotes []M2Remote

	if userConfig.Repo != "" {
		remotes = append(remotes, newLocalRemote(userConfig.Repo))
		logger.Sugar().Debugf("Add local repo: %s", userConfig.Repo)
	}
	resolver := NewPomResolver(ctx, remotes)
	resolver.fetcher.settings = userConfig
	return resolver, nil
}
