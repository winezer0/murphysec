package yarn

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/iseki0/go-yarnlock"
	"github.com/pkg/errors"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/module/pkgjs"
)

func readModuleName(dir string) (string, string) {
	f, e := pkgjs.ReadDir(dir)
	if e != nil {
		return "", ""
	}
	return f.Name, f.Version
}

func yarnFallback(dir string) ([]Dep, error) {
	pkg0, e := pkgjs.ReadDir(dir)
	if e != nil {
		return nil, e
	}
	toDependencies := func(declarations map[string]string) []Dep {
		dependencies := make([]Dep, 0, len(declarations))
		for name, version := range declarations {
			dependencies = append(dependencies, Dep{Name: name, Version: version})
		}
		return dependencies
	}
	production := toDependencies(pkg0.Dependencies)
	productionNames := make(map[string]struct{}, len(production))
	for _, dependency := range production {
		productionNames[dependency.Name] = struct{}{}
	}
	var development []Dep
	for _, dependency := range toDependencies(pkg0.DevDependencies) {
		if _, isProduction := productionNames[dependency.Name]; !isProduction {
			development = append(development, dependency)
		}
	}
	return mergeDependencyScopes(production, development), nil
}

func analyzeYarnDep(ctx context.Context, dir string) (r []Dep, e error) {
	var logger = logctx.Use(ctx).Sugar()
	f, e := os.Open(filepath.Join(dir, "yarn.lock"))
	if e != nil {
		logger.Infof("Open yarn.lock failed. %v", e)
		return yarnFallback(dir)
	}
	defer func() { _ = f.Close() }()
	data, e := io.ReadAll(io.LimitReader(f, 16*1024*1024))
	if e != nil {
		return nil, errors.Wrap(e, "Read yarn.lock failed.")
	}

	var lockfile yarnlock.LockFile
	var berryData *berryLockData
	newLock := strings.Contains(string(data), "__metadata:")
	if newLock {
		berryData, e = parseYarnLockYamlWithIndex(string(data))
		if e == nil {
			lockfile = berryData.Lockfile
			delete(lockfile, "__metadata")
		}
	} else {
		lockfile, e = yarnlock.ParseLockFileData(data)
	}
	if e != nil {
		return nil, errors.Wrap(e, "Parse lockfile failed.")
	}
	pkg, e := pkgjs.ReadDir(dir)
	if e != nil {
		return nil, e
	}
	if newLock {
		for name, ver := range pkg.Dependencies {
			pkg.Dependencies[name] = "npm:" + ver
		}
		for name, ver := range pkg.DevDependencies {
			pkg.DevDependencies[name] = "npm:" + ver
		}
		return buildDepTreeBerry(berryData, pkg), nil
	}
	return buildDepTree(lockfile, pkg), nil
}
