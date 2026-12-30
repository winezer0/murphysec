package inspector

import (
	"errors"
	"fmt"
	"github.com/package-url/packageurl-go"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/scago/inventory"
	"github.com/winezer0/scago/npmsource"
	"maps"
)

// BuildInventory converts native facts without losing declaration paths or querying catalogs.
func BuildInventory(task *model.ScanTask) (inventory.Document, error) {
	if task == nil {
		return inventory.Document{}, errors.New("inventory task is nil")
	}
	document := inventory.Document{Source: inventory.SourceGenerated, Origin: inventory.Origin{Kind: inventory.OriginAnalyzer, AnalyzerID: "murphysec", AnalyzerVersion: inventory.ModuleVersion("github.com/winezer0/murphysec/v3")}}
	indexes := make(map[string]int)
	for moduleIndex, module := range task.Modules {
		if err := retainModuleEvidence(&document, module, moduleIndex, indexes); err != nil {
			return inventory.Document{}, err
		}
	}
	if len(document.Components)+len(document.ProjectComponents) > inventory.DefaultMaxComponents || len(document.Relations) > inventory.DefaultMaxEdges || len(document.Declarations) > inventory.DefaultMaxEdges {
		return inventory.Document{}, errors.New("inventory exceeds native graph limits")
	}
	return inventory.Normalize(document), nil
}

func nativeInventoryComponent(native model.Component) inventory.Component {
	component := inventory.Component{PURL: inventory.CanonicalPURL(componentPURL(native)), Name: native.CompName, Version: native.CompVersion, DeclaredVersion: native.DeclaredVersion, VersionSource: native.VersionSource}
	if native.PackageSource != "" {
		component.Context = map[string]string{npmsource.ContextSource: native.PackageSource}
	}
	if purl, err := packageurl.FromString(component.PURL); err == nil {
		component.Name = purl.Name
		component.Namespace = purl.Namespace
		component.Ecosystem = inventory.EcosystemForPURL(component.PURL)
	}
	return component
}

func retainModuleEvidence(document *inventory.Document, module model.Module, moduleIndex int, indexes map[string]int) error {
	moduleRef := fmt.Sprint(moduleIndex, ":", module.ModulePath)
	graph := inventory.Graph{Origin: document.Origin, Entry: module.ModulePath, Module: module.ModulePath, OriginalRef: moduleRef}
	graph.ID = inventory.GraphID(graph)
	document.Graphs = append(document.Graphs, graph)
	nodeIndexes := make(map[string]int)
	relationIndexes := make(map[string]int)
	var rootNodeID string
	hasGoRoot := false
	for i, dep := range module.Dependencies {
		if isGoModuleRoot(module, i, dep) {
			hasGoRoot = true
			break
		}
	}
	if module.Project != nil || !hasGoRoot {
		root := inventory.Component{BOMRef: moduleRef, Name: module.ModuleName, Version: module.ModuleVersion}
		if module.Project != nil {
			root = nativeInventoryComponent(*module.Project)
			root.BOMRef = moduleRef
		}
		root.ID = inventory.ComponentID(root, document.Origin)
		node := inventory.Occurrence(root, document.Origin, moduleRef, map[string]string{inventory.ContextModule: module.ModulePath})
		node.Project = true
		node.GraphID = graph.ID
		document.ProjectComponents = append(document.ProjectComponents, root)
		document.Nodes = append(document.Nodes, node)
		rootNodeID = node.ID
	}
	type entry struct {
		dependency   *model.DependencyItem
		path, parent string
		project      bool
		directness   string
	}
	stack := make([]entry, 0, len(module.Dependencies))
	for i := range module.Dependencies {
		dep := &module.Dependencies[i]
		parent := rootNodeID
		if dep.DependencyRelation != model.DependencyRelationDirect && !dep.IsDirectDependency {
			parent = ""
		}
		stack = append(stack, entry{dependency: dep, path: fmt.Sprint(moduleRef, "/", i), parent: parent, project: isGoModuleRoot(module, i, *dep), directness: nativeDirectness(*dep)})
	}
	for len(stack) > 0 {
		current := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if len(document.Nodes) >= inventory.DefaultMaxNodes {
			return errors.New("inventory exceeds native node limit")
		}
		dep := current.dependency
		component := nativeInventoryComponent(dep.Component)
		reference := current.path
		if dep.InstanceRef != "" {
			reference = moduleRef + "/" + dep.InstanceRef
		}
		component.BOMRef = reference
		component.Direct = current.directness == inventory.DirectnessDirect || dep.IsDirectDependency
		component.ID = inventory.ComponentID(component, document.Origin)
		node := inventory.Occurrence(component, document.Origin, reference, cloneDeclarationContext(component.Context, module.ModulePath))
		node.GraphID, node.Directness = graph.ID, current.directness
		node.DiagnosticRef = dep.DiagnosticID
		node.Project = current.project
		if current.project {
			rootNodeID = node.ID
		}
		for _, observed := range dep.UnpropagatedDeclarations {
			observed.ID, observed.NodeID = "", node.ID
			observed.Context = cloneDeclarationContext(observed.Context, module.ModulePath)
			document.Declarations = append(document.Declarations, observed)
		}
		evidence := inventory.Reference{Kind: inventory.EvidenceModuleEntry, NodeID: reference, Location: &inventory.Location{Path: module.ModulePath, LineBase: -1, ColumnBase: -1}}
		relationIndex := -1
		if current.parent != "" {
			relation := inventory.Dependency(current.parent, node.ID)
			evidence.EdgeID = relation.ID
			var exists bool
			relationIndex, exists = relationIndexes[relation.ID]
			if !exists {
				relationIndex = len(document.Relations)
				relationIndexes[relation.ID] = relationIndex
				document.Relations = append(document.Relations, relation)
			}
		}
		node.Evidence = []inventory.Reference{evidence}
		for _, diagnostic := range dep.Diagnostics {
			scope := dep.MavenScope
			if dep.DevOnly {
				scope = inventory.ScopeDevelopment
			}
			diagnostic.Occurrences = []inventory.DiagnosticOccurrence{{ComponentRef: component.ID, NodeRef: node.ID, Module: module.ModulePath, Scope: scope, DeclaredScope: dep.MavenDeclaredScope, EffectiveScope: dep.MavenScope, Evidence: []inventory.Reference{evidence}}}
			diagnostic.AttributionComplete = true
			document.Diagnostics = append(document.Diagnostics, diagnostic)
		}
		if index, exists := nodeIndexes[node.ID]; exists {
			document.Nodes[index].Evidence = append(document.Nodes[index].Evidence, evidence)
			if node.Directness == inventory.DirectnessDirect || document.Nodes[index].Directness == inventory.DirectnessUnknown {
				document.Nodes[index].Directness = node.Directness
			}
		} else {
			nodeIndexes[node.ID] = len(document.Nodes)
			document.Nodes = append(document.Nodes, node)
		}
		if current.project {
			document.ProjectComponents = append(document.ProjectComponents, component)
		} else {
			index, exists := indexes[component.ID]
			if !exists {
				index = len(document.Components)
				indexes[component.ID] = index
				document.Components = append(document.Components, component)
			}
			target := &document.Components[index]
			scope := dep.MavenDeclaredScope
			if dep.DevOnly {
				scope = inventory.ScopeDevelopment
			}
			declaration := inventory.Declaration{NodeID: node.ID, Context: node.Context, Version: dep.DeclaredVersion, Scope: scope, DeclaredScope: dep.MavenDeclaredScope, EffectiveScope: dep.MavenScope, Exclusions: append([]string(nil), dep.MavenExclusions...), Evidence: []inventory.Reference{evidence}}
			if dep.Declaration != nil {
				declaration = *dep.Declaration
				declaration.ID, declaration.NodeID = "", node.ID
				declaration.Context = cloneDeclarationContext(declaration.Context, module.ModulePath)
				declaration.Evidence = nativeDeclarationEvidence(declaration.Evidence, evidence)
			}
			if dep.Ecosystem == "maven" {
				optional := dep.MavenOptional
				declaration.Optional = &optional
			}
			declaration.ID = inventory.DeclarationID(component.ID, declaration)
			target.Declarations = append(target.Declarations, declaration)
			if relationIndex >= 0 {
				document.Relations[relationIndex].DeclarationIDs = append(document.Relations[relationIndex].DeclarationIDs, declaration.ID)
			}
			for _, decision := range dep.Decisions {
				decision.NodeID, decision.DeclarationIDs = node.ID, []string{declaration.ID}
				decision.Context = cloneDeclarationContext(decision.Context, module.ModulePath)
				maps.Copy(decision.Context, node.Context)
				decision.Evidence = append(append([]inventory.Reference(nil), decision.Evidence...), evidence)
				document.Decisions = append(document.Decisions, decision)
			}
			if len(dep.Decisions) == 0 && dep.VersionSource == model.VersionSourceResolved && dep.DeclaredVersion != "" && dep.CompVersion != "" && dep.DeclaredVersion != dep.CompVersion {
				document.Decisions = append(document.Decisions, inventory.Decision{Kind: inventory.DecisionMediation, NodeID: node.ID, DeclarationIDs: []string{declaration.ID}, Original: dep.DeclaredVersion, Effective: dep.CompVersion, Context: node.Context, Evidence: []inventory.Reference{evidence}})
			}
			target.Evidence = append(target.Evidence, declaration.Evidence...)
			target.Direct = target.Direct || component.Direct
		}
		for i := range dep.Dependencies {
			stack = append(stack, entry{dependency: &dep.Dependencies[i], path: fmt.Sprint(current.path, "/", i), parent: node.ID, directness: childDirectness(dep.Dependencies[i], current.project)})
		}
	}
	// Standalone syntax/rules belong to this module occurrence, not merely its
	// path, which can repeat across independent native entries.
	for _, declaration := range module.Declarations {
		declaration.ID, declaration.NodeID = "", rootNodeID
		declaration.Context = cloneDeclarationContext(declaration.Context, module.ModulePath)
		document.Declarations = append(document.Declarations, declaration)
	}
	for _, decision := range module.Decisions {
		decision.ID, decision.NodeID = "", rootNodeID
		decision.Context = cloneDeclarationContext(decision.Context, module.ModulePath)
		decision.Evidence = append(append([]inventory.Reference(nil), decision.Evidence...), inventory.Reference{NodeID: moduleRef, Location: &inventory.Location{Path: module.ModulePath, LineBase: -1, ColumnBase: -1}})
		document.Decisions = append(document.Decisions, decision)
	}
	return nil
}

func cloneDeclarationContext(source map[string]string, module string) map[string]string {
	result := make(map[string]string, len(source)+1)
	for k, v := range source {
		result[k] = v
	}
	result[inventory.ContextModule] = module
	return result
}

// nativeDirectness preserves an absent/unknown classification in flat native lists.
func nativeDirectness(dependency model.DependencyItem) string {
	if dependency.IsDirectDependency || dependency.DependencyRelation == model.DependencyRelationDirect {
		return inventory.DirectnessDirect
	}
	if dependency.DependencyRelation == model.DependencyRelationTransitive {
		return inventory.DirectnessTransitive
	}
	return inventory.DirectnessUnknown
}

// Child edges establish directness only relative to a reported project root.
func childDirectness(dependency model.DependencyItem, project bool) string {
	known := nativeDirectness(dependency)
	if known != inventory.DirectnessUnknown {
		return known
	}
	if project {
		return inventory.DirectnessDirect
	}
	return ""
}

// nativeDeclarationEvidence retains explicit source roles and fills only missing
// native bindings. Module ownership is a fallback, never another declaration.
func nativeDeclarationEvidence(references []inventory.Reference, fallback inventory.Reference) []inventory.Reference {
	if len(references) == 0 {
		return []inventory.Reference{fallback}
	}
	result := append([]inventory.Reference(nil), references...)
	for i := range result {
		if result[i].NodeID == "" {
			result[i].NodeID = fallback.NodeID
		}
		if result[i].EdgeID == "" {
			result[i].EdgeID = fallback.EdgeID
		}
	}
	return result
}
