package model

import "github.com/winezer0/scago/inventory"

type DependencyItem struct {
	UnpropagatedDeclarations []inventory.Declaration `json:"unpropagated_declarations,omitempty"`
	// Decisions retain parser-reported version choices for this declaration occurrence.
	Decisions   []inventory.Decision   `json:"decisions,omitempty"`
	Diagnostics []inventory.Diagnostic `json:"diagnostics,omitempty"`
	// InstanceRef identifies a parser-local installed node. Repeated references
	// share its verified children without expanding a dependency graph into a tree.
	InstanceRef string `json:"-"`
	// Declaration retains syntax attached to this occurrence before graph export.
	Declaration *inventory.Declaration `json:"-"`
	// DiagnosticID is a scan-local identity retained across output projections.
	DiagnosticID    string   `json:"-"`
	MavenExclusions []string `json:"maven_exclusions,omitempty"`
	Component
	Dependencies       []DependencyItem   `json:"dependencies,omitempty"`
	DependencyRelation DependencyRelation `json:"dependency_relation"`
	MavenScope         string             `json:"maven_scope,omitempty"`
	MavenDeclaredScope string             `json:"maven_declared_scope,omitempty"`
	MavenOptional      bool               `json:"maven_optional,omitempty"`
	IsOnline           IsOnline           `json:"is_online"`
	IsDirectDependency bool               `json:"is_direct_dependency,omitempty"`
	DevOnly            bool               `json:"-"`
}

func (d *DependencyItem) Postprocess() {
	for i := range d.Dependencies {
		if d.Dependencies[i].DependencyRelation == DependencyRelationDirect {
			d.IsDirectDependency = true
		}
		d.Dependencies[i].Postprocess()
	}
}
