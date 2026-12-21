package sca

import "github.com/winezer0/murphysec/v3/model"

// Scope controls the inventory and its associated diagnostics together.
type Scope struct {
	ExcludeDev bool
	DirectOnly bool
}

// ForScope returns an independent inventory projection. Unknown/task warnings
// remain visible; node warnings survive only when their owning node survives.
// The original result can be reused for another scope without rescanning.
func (r *Result) ForScope(scope Scope) *Result {
	if r == nil {
		return nil
	}
	result := *r
	result.Modules = append([]model.Module(nil), r.Modules...)
	known, retained := map[string]bool{}, map[string]bool{}
	for i := range result.Modules {
		result.Modules[i].Dependencies = projectDependencies(r.Modules[i].Dependencies, scope, known, retained)
	}
	result.Warnings = nil
	for _, warning := range r.Warnings {
		if warning.DependencyID == "" || !known[warning.DependencyID] || retained[warning.DependencyID] {
			result.Warnings = append(result.Warnings, warning)
		}
	}
	result.Task = &model.ScanTask{ProjectPath: r.ProjectPath}
	if r.Task != nil {
		*result.Task = *r.Task
	}
	result.Task.Modules = result.Modules
	return &result
}

func projectDependencies(nodes []model.DependencyItem, scope Scope, known, retained map[string]bool) []model.DependencyItem {
	type visit struct {
		source   *model.DependencyItem
		target   *[]model.DependencyItem
		excluded bool
	}
	var result []model.DependencyItem
	pending := []visit{}
	for i := len(nodes) - 1; i >= 0; i-- {
		pending = append(pending, visit{source: &nodes[i], target: &result})
	}
	for len(pending) > 0 {
		current := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		node := current.source
		excluded := current.excluded || scope.ExcludeDev && node.DevOnly || scope.DirectOnly && node.DependencyRelation != model.DependencyRelationDirect
		if node.DiagnosticID != "" {
			known[node.DiagnosticID] = true
		}
		var children *[]model.DependencyItem
		if !excluded {
			if node.DiagnosticID != "" {
				retained[node.DiagnosticID] = true
			}
			copy := *node
			copy.Dependencies = make([]model.DependencyItem, 0, len(node.Dependencies))
			*current.target = append(*current.target, copy)
			children = &(*current.target)[len(*current.target)-1].Dependencies
		}
		for i := len(node.Dependencies) - 1; i >= 0; i-- {
			pending = append(pending, visit{&node.Dependencies[i], children, excluded})
		}
	}
	return result
}
