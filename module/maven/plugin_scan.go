package maven

import (
	"context"
	"github.com/winezer0/murphysec/v3/env"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/scanerr"
	"go.uber.org/zap"
	"io/fs"
	"path/filepath"
	"time"
)

func ScanDepsByPluginCommand(ctx context.Context, projectDir string, mvnCmdInfo *MvnCommandInfo) (*DepsMap, error) {
	var logger = logctx.Use(ctx)
	var profiles, e = findPomProfiles(ctx, filepath.Join(projectDir, "pom.xml"))
	if e != nil {
		logger.Warn("Error during find project profiles", zap.Error(e))
		scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenProfileResolution, Content: e.Error()})
		return nil, e
	} else {
		logger.Sugar().Infof("Found %d profiles", len(profiles))
	}
	c := PluginGraphCmd{
		MavenCmdInfo: mvnCmdInfo,
		Profiles:     profiles,
		Timeout:      time.Duration(env.MvnCommandTimeout) * time.Second,
		ScanDir:      projectDir,
	}
	if e := c.RunC(ctx); e != nil {
		logger.Sugar().Warnf("error text recorded, size: %d", len(c.ErrText))
		var scanerrKind string
		if c.TimeoutKilled {
			scanerrKind = scanerr.KindMavenTimeout
		} else {
			scanerrKind = scanerr.KindMavenFailed
		}
		scanerr.Add(ctx, scanerr.Param{
			Kind:    scanerrKind,
			Content: c.ErrText,
		})
		logger.Sugar().Error("Maven graph command execution failed", zap.Error(e))
		return nil, e
	}
	logger.Sugar().Infof("Maven graph command succeeded, collecting graph file...")
	return collectPluginResultFile(ctx, projectDir)
}

func collectPluginResultFile(ctx context.Context, projectDir string) (*DepsMap, error) {
	var logger = logctx.Use(ctx)
	var graphPaths []string
	if e := filepath.Walk(projectDir, func(path string, info fs.FileInfo, err error) error {
		if err != nil || info == nil {
			return err
		}
		if info.Name() == "dependency-graph.json" {
			logger.Sugar().Debugf("Found graph file: %s", path)
			graphPaths = append(graphPaths, path)
		}
		return nil
	}); e != nil {
		logger.Warn("Error during graph collection.", zap.Error(e))
		return nil, e
	}
	var rs = newDepsMap()
	if len(graphPaths) == 0 {
		return nil, ErrBadDepsGraph.Detailed("no Maven dependency graph files")
	}
	for _, graphPath := range graphPaths {
		logger := logger.With(zap.String("graph", graphPath))
		logger.Debug("Processing graph")
		var g PluginGraphOutput
		if e := g.ReadFromFile(graphPath); e != nil {
			logger.Error("Error during read graph file", zap.Error(e))
			return nil, e
		}
		tree, e := g.Tree()
		if e != nil {
			logger.Error("Build deps tree failed", zap.Error(e))
			return nil, e
		}
		relPath, e := filepath.Rel(projectDir, filepath.Dir(filepath.Dir(graphPath)))
		if e != nil {
			logger.Warn("Calculate relative path failed", zap.Error(e))
		}
		rs.put(tree.Coordinate, tree.Children, filepath.Join(relPath, "pom.xml"), nil)
	}
	return rs, nil
}
