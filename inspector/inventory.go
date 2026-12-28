package inspector

import (
	"errors"
	"fmt"
	"github.com/package-url/packageurl-go"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/scago/inventory"
	"github.com/winezer0/scago/localpackage"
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
	if native.LocalPackageSource != "" {
		component.Context = map[string]string{localpackage.ContextSource: native.LocalPackageSource}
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
	for _, declaration := range module.Declarations {
		declaration.ID = ""
		declaration.Context = cloneDeclarationContext(declaration.Context, module.ModulePath)
		document.Declarations = append(document.Declarations, declaration)
	}
	nodeIndexes := make(map[string]int)
	relationIndexes := make(map[string]int)
	for _, decision := range module.Decisions {
		decision.Evidence = append(append([]inventory.Reference(nil), decision.Evidence...), inventory.Reference{NodeID: moduleRef, Location: &inventory.Location{Path: module.ModulePath, LineBase: -1, ColumnBase: -1}})
		document.Decisions = append(document.Decisions, decision)
	}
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
		node := inventory.Occurrence(root, document.Origin, moduleRef, map[string]string{"module": module.ModulePath})
		node.Project = true
		document.ProjectComponents = append(document.ProjectComponents, root)
		document.Nodes = append(document.Nodes, node)
		rootNodeID = node.ID
	}
	type entry struct {
		dependency   *model.DependencyItem
		path, parent string
		project      bool
		direct       bool
	}
	stack := make([]entry, 0, len(module.Dependencies))
	for i := range module.Dependencies {
		dep := &module.Dependencies[i]
		parent := rootNodeID
		if dep.DependencyRelation == model.DependencyRelationTransitive {
			parent = ""
		}
		stack = append(stack, entry{dependency: dep, path: fmt.Sprint(moduleRef, "/", i), parent: parent, project: isGoModuleRoot(module, i, *dep), direct: dep.DependencyRelation != model.DependencyRelationTransitive})
	}
	for len(stack) > 0 {
		current := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if len(document.Nodes) >= inventory.DefaultMaxNodes {
			return errors.New("inventory exceeds native node limit")
		}
		dep := current.dependency
		for _, observed := range dep.UnpropagatedDeclarations {
			observed.Context = cloneDeclarationContext(observed.Context, module.ModulePath)
			document.Declarations = append(document.Declarations, observed)
		}
		component := nativeInventoryComponent(dep.Component)
		reference := current.path
		if dep.InstanceRef != "" {
			reference = moduleRef + "/" + dep.InstanceRef
		}
		component.BOMRef = reference
		component.Direct = current.direct || dep.IsDirectDependency
		component.ID = inventory.ComponentID(component, document.Origin)
		node := inventory.Occurrence(component, document.Origin, reference, cloneDeclarationContext(component.Context, module.ModulePath))
		node.DiagnosticRef = dep.DiagnosticID
		node.Project = current.project
		evidence := inventory.Reference{NodeID: reference, Location: &inventory.Location{Path: module.ModulePath, LineBase: -1, ColumnBase: -1}}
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
			declaration := inventory.Declaration{NodeID: node.ID, Version: dep.DeclaredVersion, Scope: scope, DeclaredScope: dep.MavenDeclaredScope, EffectiveScope: dep.MavenScope, Exclusions: append([]string(nil), dep.MavenExclusions...), Evidence: []inventory.Reference{evidence}}
			if dep.Declaration != nil {
				declaration = *dep.Declaration
				declaration.ID, declaration.NodeID = "", node.ID
				declaration.Evidence = append(append([]inventory.Reference(nil), declaration.Evidence...), evidence)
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
				decision.Context = node.Context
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
			stack = append(stack, entry{dependency: &dep.Dependencies[i], path: fmt.Sprint(current.path, "/", i), parent: node.ID, direct: dep.Dependencies[i].DependencyRelation == model.DependencyRelationDirect || current.project})
		}
	}
	return nil
}

func cloneDeclarationContext(source map[string]string, module string) map[string]string {
	result := make(map[string]string, len(source)+1)
	for k, v := range source {
		result[k] = v
	}
	result["module"] = module
	return result
}
