package scan

import (
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/sca"
)

type outputFilters struct {
	excludeDevDeps bool
	directOnlyDeps bool
}

// apply delegates all inventory scope semantics to the SDK projection.
func (f outputFilters) apply(modules []model.Module) {
	result := (&sca.Result{Modules: modules}).ForScope(sca.Scope{ExcludeDev: f.excludeDevDeps, DirectOnly: f.directOnlyDeps})
	copy(modules, result.Modules)
}
