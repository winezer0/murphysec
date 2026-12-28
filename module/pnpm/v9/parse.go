package v9

import (
	"context"
	"github.com/samber/lo"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/module/pnpm/shared"
	"github.com/winezer0/scago/inventory"
	"github.com/winezer0/scago/localpackage"
	"go.uber.org/zap"
	"gopkg.in/yaml.v3"
	"io"
	"sort"
	"strconv"
	"strings"
)

type importerDepItem struct {
	Specifier string `yaml:"specifier"`
	Version   string `yaml:"version"`
}

type importerItem struct {
	DevDependencies map[string]importerDepItem `yaml:"devDependencies"`
	Dependencies    map[string]importerDepItem `yaml:"dependencies"`
}

type snapshotItem struct {
	Dependencies map[string]string `yaml:"dependencies"`
}

func Parse(ctx context.Context, reader io.Reader) (trees []shared.DepTree, e error) {
	var d = yaml.NewDecoder(reader)
	var doc struct {
		Importers map[string]importerItem `yaml:"importers"`
		Snapshots map[string]snapshotItem `yaml:"snapshots"`
	}
	e = d.Decode(&doc)
	if e != nil {
		return
	}
	importerPaths := make([]string, 0, len(doc.Importers))
	for path := range doc.Importers {
		importerPaths = append(importerPaths, path)
	}
	sort.Strings(importerPaths)
	for _, path := range importerPaths {
		importer := doc.Importers[path]
		var c = importerHandlingCtx{
			Logger:            logctx.Use(ctx).Sugar(),
			Snapshot:          doc.Snapshots,
			Handled:           make(map[[2]string]struct{}),
			CircularDetectMap: make(map[[2]string]struct{}),
			CircularPath:      make([][2]string, 0),
		}
		var deps []model.DependencyItem
		depNames := make([]string, 0, len(importer.Dependencies))
		for name := range importer.Dependencies {
			depNames = append(depNames, name)
		}
		sort.Strings(depNames)
		for _, name := range depNames {
			obj := importer.Dependencies[name]
			var r model.DependencyItem
			r, e = c.handle(name, obj.Version, true)
			if e != nil {
				return
			}
			deps = append(deps, r)
		}
		c.Handled = make(map[[2]string]struct{})
		c.CircularDetectMap = make(map[[2]string]struct{})
		c.CircularPath = make([][2]string, 0)
		devDepNames := make([]string, 0, len(importer.DevDependencies))
		for name := range importer.DevDependencies {
			devDepNames = append(devDepNames, name)
		}
		sort.Strings(devDepNames)
		for _, name := range devDepNames {
			obj := importer.DevDependencies[name]
			var r model.DependencyItem
			r, e = c.handle(name, obj.Version, false)
			if e != nil {
				return
			}
			deps = append(deps, r)
		}
		trees = append(trees, shared.DepTree{
			Name:         path,
			Dependencies: deps,
		})
	}
	return
}

type importerHandlingCtx struct {
	Logger            *zap.SugaredLogger
	Snapshot          map[string]snapshotItem
	Handled           map[[2]string]struct{}
	CircularDetectMap map[[2]string]struct{}
	CircularPath      [][2]string
}

func (i *importerHandlingCtx) handle(name, version string, online bool) (d model.DependencyItem, e error) {
	var rKey = [2]string{name, version}
	var _, circleDetected = i.CircularDetectMap[rKey]
	defer func() {
		i.CircularPath = i.CircularPath[:len(i.CircularPath)-1]
		delete(i.CircularDetectMap, rKey)
	}()
	i.CircularDetectMap[rKey] = struct{}{}
	i.CircularPath = append(i.CircularPath, rKey)
	realVersion := splitRealVersionInVersionString(version)
	if !strings.HasPrefix(realVersion, localpackage.FilePrefix) && len(realVersion) > 1 && strings.Contains(realVersion[1:], "@") {
		var suffix string
		name, version, suffix = splitNameVersion(version)
		realVersion = version
		version += suffix
	}
	var searchKey = name + "@" + version
	d.CompName = name
	d.CompVersion = splitRealVersionInVersionString(version)
	d.Ecosystem = "npm"
	d.IsOnline.SetOnline(online)
	if strings.HasPrefix(d.CompVersion, localpackage.FilePrefix) {
		d.DeclaredVersion = d.CompVersion
	}
	f, ok := i.Snapshot[searchKey]
	if !ok {
		i.Logger.Warnf("dependency %s not found in snapshot", strconv.Quote(searchKey))
		d.Diagnostics = append(d.Diagnostics, inventory.Diagnostic{Code: shared.DiagnosticSnapshotMissing, Message: "dependency snapshot missing: " + searchKey, Ecosystem: "npm", Category: inventory.DiagnosticCoverage, CoverageImpact: inventory.CoverageIncomplete})
		return
	}
	if _, ok := i.Handled[rKey]; ok || circleDetected {
		return
	}
	i.Handled[rKey] = struct{}{}
	var pairs = lo.ToPairs(f.Dependencies)
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].Key < pairs[j].Key })
	for _, pair := range pairs {
		depName := pair.Key
		depVersion := pair.Value
		var r model.DependencyItem
		r, e = i.handle(depName, depVersion, online)
		if e != nil {
			return
		}
		d.Dependencies = append(d.Dependencies, r)
	}
	return
}

func splitRealVersionInVersionString(input string) string {
	var i = strings.Index(input, "(")
	if i < 0 {
		return input
	}
	return input[:i]
}

// splitNameVersion preserves scoped aliases and the complete peer snapshot suffix.
func splitNameVersion(input string) (name, version, suffix string) {
	if i := strings.Index(input, "("); i >= 0 {
		suffix = input[i:]
		input = input[:i]
	}
	i := strings.LastIndex(input, "@")
	if i <= 0 {
		return input, "", suffix
	}
	return input[:i], input[i+1:], suffix
}
