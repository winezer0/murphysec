package model

type DependencyItem struct {
	// DiagnosticID is a scan-local identity retained across output projections.
	DiagnosticID string `json:"-"`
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
