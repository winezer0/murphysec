package maven

import (
	"cmp"
	"errors"
	"sort"

	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/scago/inventory"
)

const (
	nativeGraphMaxBytes   = 64 << 20
	nativeGraphExcessive  = "Maven native graph exceeds input limits"
	nativeGraphInvalid    = "Maven native graph has invalid or ambiguous identities, scopes, or edges"
	nativePathsUnverified = "maven_native_paths_unverified"
	nativePathsMessage    = "Selected Maven components retained; dependency paths or reactor coverage could not be fully verified"
	nativeIncluded        = "INCLUDED"
	nativeDuplicate       = "OMITTED_FOR_DUPLICATE"
	nativeConflict        = "OMITTED_FOR_CONFLICT"
)

// nativeGraph keeps Maven's selected identities/scopes separate from display
// edges. Projection and bounded sharing use the existing effective graph.
type nativeGraph struct {
	root       *dependencyOccurrence
	nodes      []*dependencyOccurrence
	byIdentity map[dependencyIdentity]*dependencyOccurrence
	scopes     map[*dependencyOccurrence]string
	edges      effectiveDependencyGraph
}

func validatePluginGraph(g PluginGraphOutput) error {
	if len(g.Artifacts) == 0 || len(g.Artifacts) > inventory.DefaultMaxNodes || len(g.Dependencies) > inventory.DefaultMaxEdges {
		return errors.New(nativeGraphExcessive)
	}
	for _, a := range g.Artifacts {
		if a.GroupId == "" || a.ArtifactId == "" || len(a.Types) > 1 || len(a.Classifiers) > 1 {
			return errors.New(nativeGraphInvalid)
		}
	}
	for _, e := range g.Dependencies {
		if e.NumericFrom < 0 || e.NumericTo < 0 || e.NumericFrom >= len(g.Artifacts) || e.NumericTo >= len(g.Artifacts) {
			return errors.New(nativeGraphInvalid)
		}
	}
	return nil
}

func pluginOccurrence(g PluginGraphOutput, i int) *dependencyOccurrence {
	a := g.Artifacts[i]
	typ, classifier := defaultDependencyType, ""
	if len(a.Types) == 1 {
		typ = a.Types[0]
	}
	if len(a.Classifiers) == 1 {
		classifier = a.Classifiers[0]
	}
	return &dependencyOccurrence{Coordinate: Coordinate{GroupId: a.GroupId, ArtifactId: a.ArtifactId, Version: a.Version}, Identity: dependencyIdentity{a.GroupId, a.ArtifactId, typ, classifier}, Optional: a.Optional}
}

func indexSelectedGraph(selected PluginGraphOutput) (*nativeGraph, error) {
	if err := validatePluginGraph(selected); err != nil {
		return nil, err
	}
	root, err := selected.findRootNode()
	if err != nil {
		return nil, err
	}
	g := &nativeGraph{byIdentity: map[dependencyIdentity]*dependencyOccurrence{}, scopes: map[*dependencyOccurrence]string{}, edges: effectiveDependencyGraph{}}
	for i, a := range selected.Artifacts {
		node := pluginOccurrence(selected, i)
		if g.byIdentity[node.Identity] != nil || len(a.Scopes) > 1 || node.Coordinate.IsBad() {
			return nil, errors.New(nativeGraphInvalid)
		}
		if len(a.Scopes) == 1 {
			node.Scope = a.Scopes[0]
		}
		g.nodes = append(g.nodes, node)
		g.byIdentity[node.Identity], g.scopes[node] = node, node.Scope
	}
	g.root = g.nodes[root]
	for _, e := range selected.Dependencies {
		if e.Resolution != "" && e.Resolution != nativeIncluded {
			return nil, errors.New(nativeGraphInvalid)
		}
		if err := g.addEdge(g.nodes[e.NumericFrom], g.nodes[e.NumericTo], ""); err != nil {
			return nil, err
		}
	}
	return g, nil
}

func (g *nativeGraph) addEdge(from, to *dependencyOccurrence, original string) error {
	for _, edge := range g.edges[from] {
		if edge.target == to {
			return nil
		}
	}
	if g.edges.reaches(to, from) {
		return errors.New(nativeGraphInvalid)
	}
	occurrence := *to
	if original != "" && original != to.Version {
		occurrence.DeclaredVersion, occurrence.VersionSource = original, model.VersionSourceResolved
	}
	g.edges[from] = append(g.edges[from], effectiveDependencyEdge{&occurrence, to})
	return nil
}

func reconcilePluginGraphs(selected, detailed PluginGraphOutput) (*Dependency, error) {
	g, err := indexSelectedGraph(selected)
	if err != nil {
		return nil, err
	}
	fallback := g.project()
	if err := g.addDetailed(detailed); err != nil {
		return fallback, err
	}
	tree := g.project()
	for _, child := range tree.Children {
		if child.nativeRelation != model.DependencyRelationEmptyStr {
			return tree, errors.New(nativePathsMessage)
		}
	}
	return tree, nil
}

func (g *nativeGraph) addDetailed(detailed PluginGraphOutput) error {
	if err := validatePluginGraph(detailed); err != nil {
		return err
	}
	if len(detailed.Artifacts) != len(g.nodes) {
		return errors.New(nativeGraphInvalid)
	}
	nodes := make([]*dependencyOccurrence, len(detailed.Artifacts))
	seen := map[*dependencyOccurrence]bool{}
	for i := range detailed.Artifacts {
		a := pluginOccurrence(detailed, i)
		node := g.byIdentity[a.Identity]
		if node == nil || node.Version != a.Version || seen[node] {
			return errors.New(nativeGraphInvalid)
		}
		nodes[i], seen[node] = node, true
	}
	root, err := detailed.findRootNode()
	if err != nil || nodes[root] != g.root {
		return errors.New(nativeGraphInvalid)
	}
	observed := map[[2]*dependencyOccurrence]bool{}
	for _, edge := range detailed.Dependencies {
		from, to := nodes[edge.NumericFrom], nodes[edge.NumericTo]
		if edge.Resolution != "" && edge.Resolution != nativeIncluded && edge.Resolution != nativeDuplicate && edge.Resolution != nativeConflict {
			return errors.New(nativeGraphInvalid)
		}
		if from == g.root && !g.hasEdge(from, to) {
			return errors.New(nativeGraphInvalid)
		}
		if edge.Resolution == nativeConflict && (edge.Version == "" || edge.Version == to.Version) {
			return errors.New(nativeGraphInvalid)
		}
		observed[[2]*dependencyOccurrence{from, to}] = true
	}
	for from, edges := range g.edges {
		for _, edge := range edges {
			if !observed[[2]*dependencyOccurrence{from, edge.target}] {
				return errors.New(nativeGraphInvalid)
			}
		}
	}
	for _, edge := range detailed.Dependencies {
		if err := g.addEdge(nodes[edge.NumericFrom], nodes[edge.NumericTo], edge.Version); err != nil {
			return err
		}
	}
	return nil
}

func (g *nativeGraph) hasEdge(from, to *dependencyOccurrence) bool {
	for _, edge := range g.edges[from] {
		if edge.target == to {
			return true
		}
	}
	return false
}

func (g *nativeGraph) project() *Dependency {
	less := func(a, b *dependencyOccurrence) bool {
		return cmp.Or(a.Coordinate.Compare(b.Coordinate), cmp.Compare(a.Identity.typ, b.Identity.typ), cmp.Compare(a.Identity.classifier, b.Identity.classifier)) < 0
	}
	for from := range g.edges {
		sort.Slice(g.edges[from], func(i, j int) bool {
			return less(g.edges[from][i].target, g.edges[from][j].target)
		})
	}
	root := g.edges.project(g.root, g.scopes)
	// A selected display tree may hide a production path. Preserve its known
	// components as flat transitive observations, never invented direct edges.
	production := map[dependencyIdentity]bool{}
	var visit func(Dependency, bool)
	visit = func(d Dependency, test bool) {
		test = test || d.Scope == scopeTest
		if !test {
			production[dependencyIdentity{d.GroupId, d.ArtifactId, d.Type, d.Classifier}] = true
		}
		for _, child := range d.Children {
			visit(child, test)
		}
	}
	visit(*root, false)
	sort.Slice(g.nodes, func(i, j int) bool { return less(g.nodes[i], g.nodes[j]) })
	for _, node := range g.nodes {
		if node == g.root || node.Scope == scopeTest || production[node.Identity] {
			continue
		}
		dep := occurrenceDependency(node, node.Scope)
		dep.nativeRelation = model.DependencyRelationTransitive
		root.Children = append(root.Children, dep)
	}
	return root
}
