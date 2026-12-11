package yarn

import (
	"context"
	"os"
	"path/filepath"

	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/scanerr"
)

var EcoRepo = model.EcoRepo{
	Ecosystem:  "npm",
	Repository: "",
}

type Dep struct {
	Name     string
	Version  string
	DevOnly  bool
	Children []Dep
}

type packageKey struct {
	name    string
	version string
}

// mergeDependencyScopes combines production and development dependency trees.
// A package is dev-only only when no production dependency can reach it.
func mergeDependencyScopes(production, development []Dep) []Dep {
	productionPackages := make(map[packageKey]struct{})
	var collectProduction func([]Dep)
	collectProduction = func(dependencies []Dep) {
		for _, dependency := range dependencies {
			productionPackages[packageKey{dependency.Name, dependency.Version}] = struct{}{}
			collectProduction(dependency.Children)
		}
	}
	collectProduction(production)
	return mergeDependencyScopesWithProductionReachability(production, development, productionPackages)
}

func mergeDependencyScopesWithProductionReachability(production, development []Dep, productionPackages map[packageKey]struct{}) []Dep {
	var markDevelopment func([]Dep)
	markDevelopment = func(dependencies []Dep) {
		for i := range dependencies {
			_, reachableFromProduction := productionPackages[packageKey{dependencies[i].Name, dependencies[i].Version}]
			dependencies[i].DevOnly = !reachableFromProduction
			markDevelopment(dependencies[i].Children)
		}
	}
	markDevelopment(development)

	merged := make([]Dep, 0, len(production)+len(development))
	seen := make(map[packageKey]struct{}, len(production)+len(development))
	for _, group := range [][]Dep{production, development} {
		for _, dependency := range group {
			key := packageKey{dependency.Name, dependency.Version}
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			merged = append(merged, dependency)
		}
	}
	return merged
}

func mapToModel(deps []Dep) []model.DependencyItem {
	r := _mapToModel(deps)
	for i := range r {
		r[i].DependencyRelation = model.DependencyRelationDirect
	}
	return r
}
func _mapToModel(deps []Dep) []model.DependencyItem {
	var r = make([]model.DependencyItem, len(deps))
	for i := range deps {
		r[i] = model.DependencyItem{
			Component: model.Component{
				CompName:    deps[i].Name,
				CompVersion: deps[i].Version,
				EcoRepo:     EcoRepo,
			},
			Dependencies:       _mapToModel(deps[i].Children),
			DependencyRelation: model.DependencyRelationTransitive,
			DevOnly:            deps[i].DevOnly,
		}
	}
	return r
}

type Inspector struct{}

func (Inspector) SupportFeature(feature model.InspectorFeature) bool {
	return model.InspectorFeatureAllowNested&feature > 0
}

func (Inspector) String() string {
	return "Yarn"
}

func (Inspector) CheckDir(ctx context.Context, dir string) bool {
	info, e := os.Stat(filepath.Join(dir, "yarn.lock"))
	return e == nil && !info.IsDir()
}

func (Inspector) InspectProject(ctx context.Context) error {
	task := model.UseInspectionTask(ctx)
	var logger = logctx.Use(ctx).Sugar()
	dir := task.Dir()
	if _, err := os.Stat(filepath.Join(dir, "package.json")); os.IsNotExist(err) {
		logger.Warnf("skip yarn lockfile without package.json: %s", dir)
		scanerr.Add(ctx, scanerr.Param{
			Kind:    scanerr.KindYarnManifestMissing,
			Content: "yarn.lock was found without a package.json; dependency scope cannot be determined",
		})
		return nil
	} else if err != nil {
		return err
	}
	logger.Info("yarn inspect.", dir)
	rs, e := analyzeYarnDep(ctx, dir)

	if e != nil {
		return e
	}
	m := model.Module{
		PackageManager: "yarn",
		ModuleName:     filepath.Base(dir),
		ModulePath:     filepath.Join(dir, "yarn.lock"),
		Dependencies:   mapToModel(rs),
	}
	if n, v := readModuleName(dir); n != "" {
		m.ModuleName = n
		m.ModuleVersion = v
	}
	task.AddModule(m)
	return nil
}
