package maven

import "github.com/vifraa/gopom"

const (
	scopeCompile  = "compile"
	scopeRuntime  = "runtime"
	scopeTest     = "test"
	scopeProvided = "provided"
	scopeSystem   = "system"
	scopeImport   = "import"
	optionalTrue  = "true"
)

// dependencyScope derives the effective edge scope for this project. Optional
// dependencies belong to their declaring project but not its consumers.
func dependencyScope(parent string, dep gopom.Dependency, root bool) (string, bool) {
	scope := dep.Scope
	if scope == "" {
		scope = scopeCompile
	}
	if root {
		return scope, true
	}
	if !transitiveDependencyEligible(dep) {
		return "", false
	}
	switch parent {
	case scopeSystem:
		return "", false
	case scopeProvided, scopeTest, scopeRuntime:
		return parent, true
	default:
		return scope, true
	}
}

func projectManagement(pom *Pom) map[dependencyIdentity]gopom.Dependency {
	management := make(map[dependencyIdentity]gopom.Dependency)
	for _, dep := range pom.ListDependencyManagements() {
		management[identityOf(dep)] = dep
	}
	return management
}

func manageTransitiveDependency(dep, managed gopom.Dependency) gopom.Dependency {
	if managed.Version != "" {
		dep.Version = managed.Version
	}
	if managed.Scope != "" {
		dep.Scope = managed.Scope
	}
	dep.Exclusions = _mergeExclusions(dep.Exclusions, managed.Exclusions)
	return dep
}

// transitiveDependencyEligible evaluates the owner's effective declaration,
// before consumer management can change its scope.
func transitiveDependencyEligible(dep gopom.Dependency) bool {
	switch dep.Scope {
	case scopeTest, scopeProvided, scopeSystem, scopeImport:
		return false
	}
	return dep.Optional != optionalTrue
}
