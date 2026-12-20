package maven

import (
	"context"
	"github.com/winezer0/murphysec/v3/env"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/scanerr"
	"go.uber.org/zap"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const pluginGraphRunPrefix = "murphy-maven-graph-"

func ScanDepsByPluginCommand(ctx context.Context, projectDir string, mvnCmdInfo *MvnCommandInfo) (*DepsMap, error) {
	var logger = logctx.Use(ctx)
	if _, err := readPomFile(ctx, filepath.Join(projectDir, "pom.xml")); err != nil {
		scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenProfileResolution, Content: err.Error()})
		return nil, err
	}
	// Reserve a unique name outside the source tree. Only this invocation's
	// per-module outputs may be consumed; inactive modules can contain old graphs.
	runDir, err := os.MkdirTemp("", pluginGraphRunPrefix)
	if err != nil {
		return nil, err
	}
	defer removePluginArtifact(ctx, runDir)
	fileName := filepath.Base(runDir) + ".json"
	c := PluginGraphCmd{
		MavenCmdInfo:   mvnCmdInfo,
		OutputFileName: fileName,
		Timeout:        time.Duration(env.MvnCommandTimeout) * time.Second,
		ScanDir:        projectDir,
	}
	runErr := c.RunC(ctx)
	graphPaths, collectErr := findPluginGraphFiles(projectDir, fileName)
	defer func() {
		for _, path := range graphPaths {
			removePluginArtifact(ctx, path)
		}
	}()
	if runErr != nil {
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
		logger.Sugar().Error("Maven graph command execution failed", zap.Error(runErr))
		return nil, runErr
	}
	if collectErr != nil {
		return nil, collectErr
	}
	logger.Sugar().Infof("Maven graph command succeeded, collecting graph file...")
	return collectPluginResultFile(ctx, projectDir, graphPaths)
}

func removePluginArtifact(ctx context.Context, path string) {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		logctx.Use(ctx).Warn("Remove Maven invocation artifact failed", zap.String("path", path), zap.Error(err))
	}
}

func findPluginGraphFiles(projectDir, fileName string) ([]string, error) {
	var graphPaths []string
	err := filepath.WalkDir(projectDir, func(path string, info fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && info.Name() == fileName {
			graphPaths = append(graphPaths, path)
		}
		return nil
	})
	return graphPaths, err
}

func collectPluginResultFile(ctx context.Context, projectDir string, graphPaths []string) (*DepsMap, error) {
	var logger = logctx.Use(ctx)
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
		rs.put(tree.Coordinate, tree.Children, filepath.Join(relPath, "pom.xml"))
	}
	return rs, nil
}
