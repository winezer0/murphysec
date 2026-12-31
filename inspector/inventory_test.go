package inspector

import (
	"fmt"
	"github.com/winezer0/murphysec/v4/model"
	"github.com/winezer0/scago/inventory"
	"github.com/winezer0/scago/sbom"
	"testing"
)

func TestInventoryDecisionsStayBoundToModuleAndDeclaration(t *testing.T) {
	task := &model.ScanTask{}
	for i, version := range []string{"2", "3"} {
		module := fmt.Sprintf("module-%d/pom.xml", i)
		task.Modules = append(task.Modules, model.Module{ModuleName: module, ModulePath: module, Dependencies: []model.DependencyItem{{Component: model.Component{CompName: "fixture:library", CompVersion: version, DeclaredVersion: "1", EcoRepo: model.EcoRepo{Ecosystem: "maven"}}, Declaration: &inventory.Declaration{Version: "1", Evidence: []inventory.Reference{{Kind: inventory.EvidenceManifest, Location: &inventory.Location{Path: module, LineBase: -1, ColumnBase: -1}}}}, Decisions: []inventory.Decision{{Kind: inventory.DecisionMediation, Original: "1", Effective: version, Context: map[string]string{inventory.NPMOverrideStatus: inventory.NPMOverrideUnverified}}}}}})
	}
	doc, err := BuildInventory(task)
	if err != nil {
		t.Fatal(err)
	}
	for _, decision := range doc.Decisions {
		if decision.Context[inventory.NPMOverrideStatus] != inventory.NPMOverrideUnverified || decision.Context[inventory.ContextModule] == "" {
			t.Fatalf("native decision attributes or module lost: %+v", decision)
		}
	}
	for _, module := range task.Modules {
		if _, exists := module.Dependencies[0].Decisions[0].Context[inventory.ContextModule]; exists {
			t.Fatal("binding mutated native context")
		}
	}
	resolutions := inventory.DeclarationResolutions(doc)
	if len(doc.Components) != 2 || len(resolutions) != 2 {
		t.Fatalf("module decisions collapsed: %+v", doc)
	}
	for _, c := range doc.Components {
		for _, declaration := range c.Declarations {
			resolution := resolutions[declaration.ID]
			if resolution.Conflict || resolution.Version != c.Version {
				t.Fatalf("cross-module decision: %+v", resolution)
			}
		}
	}
	if err := inventory.ValidateReferences(doc); err != nil {
		t.Fatal(err)
	}
}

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

func TestComposerSameFileSourcesKeepOccurrenceIdentity(t *testing.T) {
	source := inventory.Reference{Kind: inventory.EvidenceLockfile, Location: &inventory.Location{Path: "composer.lock", LineBase: -1, ColumnBase: -1}}
	child := func(version string) model.DependencyItem {
		return model.DependencyItem{Component: model.Component{CompName: "vendor/shared", CompVersion: "1.5.0", DeclaredVersion: version, EcoRepo: model.EcoRepo{Ecosystem: "composer"}}, Declaration: &inventory.Declaration{Version: version, Evidence: []inventory.Reference{source}}}
	}
	task := &model.ScanTask{Modules: []model.Module{{ModulePath: "composer.json", Dependencies: []model.DependencyItem{
		{Component: model.Component{CompName: "vendor/left", CompVersion: "1", EcoRepo: model.EcoRepo{Ecosystem: "composer"}}, Dependencies: []model.DependencyItem{child("^1")}},
		{Component: model.Component{CompName: "vendor/right", CompVersion: "2", EcoRepo: model.EcoRepo{Ecosystem: "composer"}}, Dependencies: []model.DependencyItem{child(">=1")}},
	}}}}
	doc, err := BuildInventory(task)
	if err != nil {
		t.Fatal(err)
	}
	if err := inventory.ValidateReferences(doc); err != nil {
		t.Fatal(err)
	}
	for _, c := range doc.Components {
		if c.PURL != "pkg:composer/vendor/shared@1.5.0" {
			continue
		}
		if len(c.Declarations) != 2 || len(c.Evidence) != 2 {
			t.Fatalf("lost occurrences: %+v", c)
		}
		if c.Evidence[0].NodeID == c.Evidence[1].NodeID || c.Evidence[0].EdgeID == c.Evidence[1].EdgeID {
			t.Fatalf("source identities collapsed: %+v", c.Evidence)
		}
		for _, d := range c.Declarations {
			if len(d.Evidence) != 1 || d.Evidence[0].Kind != inventory.EvidenceLockfile || d.Evidence[0].Location.Path != "composer.lock" {
				t.Fatalf("module entry mixed into declaration: %+v", d)
			}
		}
		if task.Modules[0].Dependencies[0].Dependencies[0].Declaration.Evidence[0].NodeID != "" {
			t.Fatal("mutated native input")
		}
		return
	}
	t.Fatal("shared package missing")
}
