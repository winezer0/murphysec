package inspector

import (
	"testing"

	"github.com/winezer0/murphysec/v4/model"
	"github.com/winezer0/scago/inventory"
)

func TestNativeUnknownDirectnessAndRepeatedModulesStayIndependent(t *testing.T) {
	module := model.Module{ModuleName: "app", ModulePath: "pom.xml"}
	module.Declarations = []inventory.Declaration{{SubjectPURL: "pkg:maven/g/optional@1", Version: "1", Disposition: inventory.DeclarationNotPropagated, Reason: inventory.ReasonExternalOptional}}
	for _, relation := range []model.DependencyRelation{model.DependencyRelationUnknown, model.DependencyRelationTransitive, model.DependencyRelationDirect} {
		module.Dependencies = append(module.Dependencies, model.DependencyItem{InstanceRef: relation.String(), DependencyRelation: relation,
			Component:   model.Component{CompName: "g:" + relation.String(), CompVersion: "1", EcoRepo: model.EcoRepo{Ecosystem: "maven"}},
			Declaration: &inventory.Declaration{Version: "1", Conditions: []string{"os.name == Linux"}}})
	}
	doc, err := BuildInventory(&model.ScanTask{Modules: []model.Module{module, module}})
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Graphs) != 2 || len(doc.Nodes) != 8 || len(doc.Relations) != 2 {
		t.Fatalf("invented flat edges or collapsed independent graphs: graphs=%d nodes=%d relations=%d", len(doc.Graphs), len(doc.Nodes), len(doc.Relations))
	}
	counts := map[string]int{}
	for _, node := range doc.Nodes {
		if !node.Project {
			counts[node.Directness]++
		}
	}
	for _, kind := range []string{inventory.DirectnessDirect, inventory.DirectnessTransitive, inventory.DirectnessUnknown} {
		if counts[kind] != 2 {
			t.Fatalf("lost native classification: %+v", counts)
		}
	}
	for _, component := range doc.Components {
		if len(component.Declarations) != 2 || len(component.Declarations[0].Conditions) != 1 {
			t.Fatalf("lost conditional declarations: %+v", component)
		}
	}
	if len(doc.Declarations) != 2 || doc.Declarations[0].NodeID == "" || doc.Declarations[0].NodeID == doc.Declarations[1].NodeID {
		t.Fatal("standalone observations collapsed across independent modules")
	}
	bound := inventory.WithOrigin(doc, inventory.Origin{Kind: inventory.OriginAnalyzer, AnalyzerID: "murphysec", RunID: "sdk-run"})
	data, err := inventory.Marshal(bound)
	if err != nil {
		t.Fatal(err)
	}
	read, err := inventory.Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	result, err := inventory.NewResult(read, inventory.Execution{})
	if err != nil {
		t.Fatal(err)
	}
	view, err := result.ForScope(inventory.Scope{DirectOnly: true})
	if err != nil || len(view.Document.Components) != 2 || view.Status != inventory.StatusPartial {
		t.Fatalf("scope lost unknown or included transitive: %+v %v", view, err)
	}
}
