package maven

import (
	"context"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"go.uber.org/zap"
	"path/filepath"
)

func BackupResolve(ctx context.Context, projectDir string) (*DepsMap, error) {
	projectDir, err := filepath.Abs(projectDir)
	if err != nil {
		return nil, err
	}
	var rs = newDepsMap()
	var logger = logctx.Use(ctx)
	logger.Sugar().Infof("Backup scan: %s", projectDir)
	resolver, e := prepareResolver(ctx)
	if e != nil {
		return nil, e
	}
	ctx = resolver.resolutionContext(ctx)
	poms, e := readLocalProject(ctx, projectDir)
	if e != nil {
		return nil, e
	}
	logger.Sugar().Infof("Found %d pom file", len(poms))
	for _, pom := range poms {
		resolver.addPom(pom)
	}
	for _, pom := range poms {
		coordinate := pom.Coordinate()
		logger.Sugar().Infof("Build dependency tree: %s", pom.Coordinate())
		tree := BuildDepTree(ctx, resolver, coordinate)
		relPath, e := filepath.Rel(projectDir, pom.Path)
		if e != nil {
			logger.Warn("Calculate relative-path failed", zap.Error(e), zap.Any("path", pom.Path))
		}
		rs.put(coordinate, tree.Children, relPath)
	}
	return rs, nil
}

func prepareResolver(ctx context.Context) (*PomResolver, error) {
	logger := logctx.Use(ctx)
	userConfig, e := GetMvnConfig(ctx)
	if e != nil {
		return nil, e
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
