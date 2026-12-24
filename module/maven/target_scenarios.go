package maven

import (
	"context"
	"strings"

	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/scago/inventory"
	"github.com/winezer0/scago/versionaudit/mavenversion"
)

type targetResolution struct {
	deps     *DepsMap
	warnings []scanerr.Param
}

func resolveTargetScenarios(ctx context.Context, dir string, target inventory.MavenEnvironment) (*DepsMap, error) {
	targets, err := mavenversion.Targets(target.JDK, target.JDKPolicy)
	if err != nil {
		return nil, err
	}
	results, conditions, err := mavenversion.Explore(ctx, targets, func(branch context.Context) (targetResolution, error) {
		branch = scanerr.WithCtx(branch)
		deps, err := backupResolve(branch, dir)
		if scenario := mavenversion.ScenarioFrom(branch); scenario != nil {
			logctx.Use(branch).Sugar().Debugf(mavenversion.ScenarioTraceLog, scenario.PendingCondition(), scenario.Conditions())
		}
		return targetResolution{deps: deps, warnings: scanerr.GetAll(branch)}, err
	})
	if err != nil {
		return nil, err
	}
	// A path present in every completed hypothesis stays unconditional.
	presence := map[string]int{}
	for _, result := range results {
		seen := map[string]bool{}
		for _, entry := range result.deps.ListAllEntries() {
			visitTargetDependencies(entry.children, entry.relativePath, func(key string, _ *Dependency) { seen[key] = true })
		}
		for key := range seen {
			presence[key]++
		}
	}
	merged := newDepsMap()
	for i, result := range results {
		for _, warning := range result.warnings {
			scanerr.Add(ctx, warning)
		}
		for _, entry := range result.deps.ListAllEntries() {
			visitTargetDependencies(entry.children, entry.relativePath, func(key string, dep *Dependency) {
				if presence[key] != len(results) {
					dep.Conditions = []string{strings.Join(conditions[i], " && ")}
				}
			})
			key := moduleIdentity{entry.coordinate, entry.relativePath}
			if old, ok := merged.m[key]; ok {
				entry.children = append(old.children, entry.children...)
			}
			merged.m[key] = entry
		}
	}
	return merged, nil
}

func visitTargetDependencies(deps []Dependency, path string, visit func(string, *Dependency)) {
	for i := range deps {
		dep := &deps[i]
		key := path + "/" + dep.Coordinate.String() + ":" + dep.Scope + ":" + dep.Type + ":" + dep.Classifier + ":" + strings.Join(dep.Exclusions, "\x00")
		visit(key, dep)
		visitTargetDependencies(dep.Children, key, visit)
	}
}
