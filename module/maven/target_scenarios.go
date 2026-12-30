package maven

import (
	"context"
	"errors"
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
	results, conditions, err := mavenversion.Explore(mavenversion.WithTargetOS(ctx, target.OS), targets, inventory.MavenExplorationLimits{}, func(branch context.Context) (targetResolution, error) {
		branch = withDeferredProfiles(scanerr.WithCtx(branch))
		deps, err := backupResolve(branch, dir)
		if scenario := mavenversion.ScenarioFrom(branch); scenario != nil {
			logctx.Use(branch).Sugar().Debugf(mavenversion.ScenarioTraceLog, scenario.PendingCondition(), scenario.Conditions())
		}
		return targetResolution{deps: deps, warnings: scanerr.GetAll(branch)}, err
	})
	limited := false
	if err != nil {
		var limit *mavenversion.ScenarioLimitError
		if !errors.As(err, &limit) || len(results) == 0 {
			return nil, err
		}
		d := limit.Diagnostic()
		scanerr.Add(ctx, scanerr.Param{Kind: d.Code, Content: d.Message, UnknownConditions: d.UnknownConditions})
		limited = true
	}
	// Only exhaustive exploration proves a path unconditional.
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
		for key, entry := range result.deps.m {
			for j := range entry.declarations {
				entry.declarations[j].ID = ""
				entry.declarations[j].Conditions = append([]string(nil), conditions[i]...)
			}
			result.deps.m[key] = entry
		}
		for _, warning := range result.warnings {
			scanerr.Add(ctx, warning)
		}
		for _, entry := range result.deps.ListAllEntries() {
			visitTargetDependencies(entry.children, entry.relativePath, func(key string, dep *Dependency) {
				if limited || presence[key] != len(results) {
					dep.Conditions = []string{strings.Join(conditions[i], " && ")}
				}
			})
			key := moduleIdentity{entry.coordinate, entry.relativePath}
			if old, ok := merged.m[key]; ok {
				entry.children = append(old.children, entry.children...)
				entry.declarations = append(old.declarations, entry.declarations...)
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
