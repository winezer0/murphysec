package scan

import "github.com/winezer0/murphysec/v3/model"

type outputFilters struct {
	excludeDevDeps bool
	directOnlyDeps bool
}

// apply filters only this invocation's output tree.
func (f outputFilters) apply(modules []model.Module) {
	if !f.excludeDevDeps && !f.directOnlyDeps {
		return
	}
	for i := range modules {
		modules[i].Dependencies = f.filterDependencyItems(modules[i].Dependencies)
	}
}

func (f outputFilters) filterDependencyItems(in []model.DependencyItem) []model.DependencyItem {
	if len(in) == 0 {
		return in
	}
	out := in[:0]
	for _, dep := range in {
		if f.excludeDevDeps && dep.DevOnly {
			continue
		}
		if f.directOnlyDeps && dep.DependencyRelation != model.DependencyRelationDirect {
			continue
		}
		dep.Dependencies = f.filterDependencyItems(dep.Dependencies)
		out = append(out, dep)
	}
	return out
}
