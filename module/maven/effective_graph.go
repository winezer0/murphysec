package maven

import (
	"context"
	"strings"

	"github.com/vifraa/gopom"
	"github.com/winezer0/scago/inventory"
)

// dependencyOccurrence retains incoming declaration/path evidence separately
// from the selected occurrence whose POM contributes effective descendants.
type dependencyOccurrence struct {
	Evidence, VersionEvidence []inventory.Reference
	Diagnostics               []inventory.Diagnostic
	Coordinate
	Children                                                           []*dependencyOccurrence
	Parent, Selected                                                   *dependencyOccurrence
	Exclusion                                                          *exclusionMap
	Identity                                                           dependencyIdentity
	Scope, ManagedScope, DeclaredScope, DeclaredVersion, VersionSource string
	RequirementVersion                                                 string
	Optional                                                           bool
	DeclaredExclusions                                                 []string
	ctx                                                                context.Context
}

type effectiveDependencyEdge struct{ occurrence, target *dependencyOccurrence }
type effectiveDependencyGraph map[*dependencyOccurrence][]effectiveDependencyEdge

func effectiveDependencyTree(root *dependencyOccurrence) *Dependency {
	graph := effectiveDependencyGraph{}
	queue := []*dependencyOccurrence{root}
	seen := map[*dependencyOccurrence]bool{}
	for len(queue) > 0 {
		parent := queue[0]
		queue = queue[1:]
		if seen[parent] {
			continue
		}
		seen[parent] = true
		for _, occurrence := range parent.Children {
			target := occurrence.Selected
			if target == nil {
				target = occurrence
			}
			if graph.reaches(target, parent) {
				// Joining omitted references can close a cycle even when the
				// original exclusion contexts do not. Do not call that a source
				// cycle; the collection guard diagnoses real ancestor edges.
				continue
			}
			graph[parent] = append(graph[parent], effectiveDependencyEdge{occurrence, target})
			queue = append(queue, target)
		}
	}
	scopes := graph.scopes(root)
	return graph.project(root, scopes)
}

func (g effectiveDependencyGraph) reaches(start, target *dependencyOccurrence) bool {
	queue := []*dependencyOccurrence{start}
	seen := map[*dependencyOccurrence]bool{}
	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]
		if node == target {
			return true
		}
		if seen[node] {
			continue
		}
		seen[node] = true
		for _, edge := range g[node] {
			queue = append(queue, edge.target)
		}
	}
	return false
}

// Direct scope is authoritative. Transitive occurrences contribute to Maven's
// effective scope, even when their declaration path did not win expansion.
func (g effectiveDependencyGraph) scopes(root *dependencyOccurrence) map[*dependencyOccurrence]string {
	scopes := map[*dependencyOccurrence]string{root: scopeCompile}
	direct := map[*dependencyOccurrence]bool{}
	var queue []*dependencyOccurrence
	for _, edge := range g[root] {
		scopes[edge.target] = edge.occurrence.Scope
		direct[edge.target] = true
		queue = append(queue, edge.target)
	}
	for len(queue) > 0 {
		parent := queue[0]
		queue = queue[1:]
		for _, edge := range g[parent] {
			child := edge.target
			if direct[child] {
				continue
			}
			scope, included := dependencyScope(scopes[parent], gopom.Dependency{Scope: edge.occurrence.ManagedScope}, false)
			if included && effectiveScopeRank(scope) > effectiveScopeRank(scopes[child]) {
				scopes[child] = scope
				queue = append(queue, child)
			}
		}
	}
	return scopes
}

func effectiveScopeRank(scope string) int {
	switch scope {
	case scopeCompile:
		return 4
	case scopeRuntime:
		return 3
	case scopeProvided:
		return 2
	case scopeTest:
		return 1
	default:
		return 0
	}
}

// The public MurphySec model is a value tree. Expand each effective node at
// most once per test/non-test ancestry, so filtering test roots cannot discard
// production descendants. Other incoming references remain bounded leaves.
func (g effectiveDependencyGraph) project(root *dependencyOccurrence, scopes map[*dependencyOccurrence]string) *Dependency {
	type output struct {
		dependency Dependency
		children   []*output
		node       *dependencyOccurrence
		test       bool
	}
	type expansion struct {
		node *dependencyOccurrence
		test bool
	}
	result := &output{dependency: occurrenceDependency(root, scopes[root]), node: root}
	queue := []*output{result}
	expanded := map[expansion]bool{}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		key := expansion{current.node, current.test}
		if expanded[key] {
			continue
		}
		expanded[key] = true
		for _, edge := range g[current.node] {
			dep := occurrenceDependency(edge.target, scopes[edge.target])
			dep.DeclaredVersion = edge.occurrence.DeclaredVersion
			dep.DeclaredScope = edge.occurrence.DeclaredScope
			dep.VersionSource = edge.occurrence.VersionSource
			dep.Evidence = append([]inventory.Reference(nil), edge.occurrence.Evidence...)
			dep.VersionEvidence = append([]inventory.Reference(nil), edge.occurrence.VersionEvidence...)
			dep.Optional = edge.occurrence.Optional
			dep.Exclusions = append([]string(nil), edge.occurrence.DeclaredExclusions...)
			child := &output{dependency: dep, node: edge.target, test: current.test || dep.Scope == scopeTest}
			current.children = append(current.children, child)
			queue = append(queue, child)
		}
	}
	var convert func(*output) Dependency
	convert = func(node *output) Dependency {
		dep := node.dependency
		for _, child := range node.children {
			dep.Children = append(dep.Children, convert(child))
		}
		return dep
	}
	dep := convert(result)
	return &dep
}

func occurrenceDependency(node *dependencyOccurrence, scope string) Dependency {
	dep := Dependency{Exclusions: append([]string(nil), node.DeclaredExclusions...), Coordinate: node.Coordinate, Scope: scope, Type: node.Identity.typ, Classifier: node.Identity.classifier, DeclaredScope: node.DeclaredScope, Optional: node.Optional, DeclaredVersion: node.DeclaredVersion, VersionSource: node.VersionSource}
	dep.Diagnostics = node.Diagnostics
	if dep.Coordinate.IsBad() && !strings.ContainsAny(dep.Version, "[(") {
		dep.Version = ""
	}
	return dep
}
