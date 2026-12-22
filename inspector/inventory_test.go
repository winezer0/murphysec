package inspector

import (
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/scago/inventory"
	"github.com/winezer0/scago/sbom"
	"testing"
)

func TestInventoryKeepsIndependentOccurrencesAndDevelopmentDeclarations(t *testing.T) {
	dependency := model.DependencyItem{Component: model.Component{CompName: "fixture:library", CompVersion: "1", DeclaredVersion: "[1,2)", EcoRepo: model.EcoRepo{Ecosystem: "maven"}, MavenClassifier: "tests"}, DependencyRelation: model.DependencyRelationDirect, MavenDeclaredScope: "test", MavenOptional: true, DevOnly: true}
	task := &model.ScanTask{Modules: []model.Module{{ModuleName: "first", ModulePath: "first/pom.xml", Dependencies: []model.DependencyItem{dependency}}, {ModuleName: "second", ModulePath: "second/pom.xml", Dependencies: []model.DependencyItem{dependency}}}}
	for i := range task.Modules {
		task.Modules[i].Dependencies[0].VersionSource = model.VersionSourceResolved
	}
	doc, err := BuildInventory(task)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 1 || len(doc.ProjectComponents) != 2 || len(doc.Nodes) != 4 || len(doc.Relations) != 2 {
		t.Fatalf("graph counts: components=%d roots=%d nodes=%d relations=%d", len(doc.Components), len(doc.ProjectComponents), len(doc.Nodes), len(doc.Relations))
	}
	component := doc.Components[0]
	if len(inventory.DeclarationResolutions(doc)) != 2 {
		t.Fatal("mediation lost declaration/occurrence references")
	}
	if len(component.Declarations) != 2 || component.Declarations[0].Optional == nil || !*component.Declarations[0].Optional || !inventory.DevelopmentOnly(component) {
		t.Fatalf("declarations=%+v", component.Declarations)
	}
	if err := inventory.ValidateReferences(doc); err != nil {
		t.Fatal(err)
	}
	data, err := inventory.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = inventory.Unmarshal(data); err != nil {
		t.Fatal(err)
	}
	standard, err := sbom.MarshalCycloneDX(doc)
	if err != nil {
		t.Fatal(err)
	}
	imported, err := sbom.Parse(standard, "", "", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(imported.Document.Relations) != 2 || len(imported.Document.Nodes) != 4 {
		t.Fatal("standard graph collapsed module paths")
	}
	if _, err := BuildInventory(nil); err == nil {
		t.Fatal("nil task accepted")
	}
}
