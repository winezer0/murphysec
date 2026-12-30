package maven

import (
	"context"
	"errors"
	"github.com/winezer0/murphysec/v3/env"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/scanerr"
	"go.uber.org/zap"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const pluginGraphRunPrefix = "murphy-maven-graph-"

func ScanDepsByPluginCommand(ctx context.Context, projectDir string, mvnCmdInfo *MvnCommandInfo) (*DepsMap, error) {
	if _, err := readPomFile(ctx, filepath.Join(projectDir, "pom.xml")); err != nil {
		scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenProfileResolution, Content: err.Error()})
		return nil, err
	}
	selected, selectedErr := observePluginGraphs(ctx, projectDir, mvnCmdInfo, false)
	if len(selected) == 0 {
		return nil, errors.Join(selectedErr, ErrBadDepsGraph.Detailed(nativePathsMessage))
	}
	var detailed map[string]PluginGraphOutput
	var detailedErr error
	if ctx.Err() == nil {
		detailed, detailedErr = observePluginGraphs(ctx, projectDir, mvnCmdInfo, true)
	}
	rs := newDepsMap()
	err := errors.Join(selectedErr, detailedErr, ctx.Err())
	if len(detailed) != len(selected) {
		err = errors.Join(err, ErrBadDepsGraph.Detailed(nativePathsMessage))
	}
	paths := make([]string, 0, len(selected))
	for path := range selected {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		graph := selected[path]
		tree, issue := reconcilePluginGraphs(graph, detailed[path])
		err = errors.Join(err, issue)
		if tree != nil {
			rs.put(tree.Coordinate, tree.Children, path)
		}
	}
	if err != nil {
		scanerr.Add(ctx, scanerr.Param{Kind: nativePathsUnverified, Content: nativePathsMessage})
	}
	if len(rs.m) == 0 {
		return nil, errors.Join(err, ErrBadDepsGraph.Detailed(nativeGraphInvalid))
	}
	return rs, err
}

func observePluginGraphs(ctx context.Context, projectDir string, info *MvnCommandInfo, detailed bool) (map[string]PluginGraphOutput, error) {
	if info == nil {
		return nil, ErrMvnNotFound
	}
	logger := logctx.Use(ctx)
	// Reserve a unique name outside the source tree. Only this invocation's
	// per-module outputs may be consumed; inactive modules can contain old graphs.
	runDir, err := os.MkdirTemp("", pluginGraphRunPrefix)
	if err != nil {
		return nil, err
	}
	defer removePluginArtifact(ctx, runDir)
	fileName := filepath.Base(runDir) + ".json"
	c := PluginGraphCmd{
		MavenCmdInfo:   info,
		detailed:       detailed,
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
	}
	graphs := map[string]PluginGraphOutput{}
	err = errors.Join(runErr, collectErr)
	for _, graphPath := range graphPaths {
		var graph PluginGraphOutput
		if issue := graph.ReadFromFile(graphPath); issue != nil {
			err = errors.Join(err, issue)
			continue
		}
		path, issue := filepath.Rel(projectDir, filepath.Dir(filepath.Dir(graphPath)))
		if issue != nil {
			err = errors.Join(err, issue)
			continue
		}
		graphs[filepath.Join(path, "pom.xml")] = graph
	}
	if len(graphPaths) == 0 {
		err = errors.Join(err, ErrBadDepsGraph.Detailed(nativePathsMessage))
	}
	return graphs, err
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
