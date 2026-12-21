package inspector

import (
	"encoding/json"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
)

func TestDependencyGraphMavenDefaultArtifactIdentity(t *testing.T) {
	graph := DependencyGraph{nodeIndex: map[model.Component]int{}}
	component := model.Component{CompName: "fixture:library", CompVersion: "1", EcoRepo: model.EcoRepo{Ecosystem: "maven"}}
	unqualified := graph.indexOf(component)
	component.MavenType = "jar"
	if graph.indexOf(component) != unqualified {
		t.Fatal("implicit and explicit jar produced distinct dependency nodes")
	}
	component.MavenClassifier = "tests"
	if graph.indexOf(component) == unqualified {
		t.Fatal("classifier variant merged into ordinary dependency")
	}
	component.MavenClassifier, component.MavenType = "", "pom"
	if graph.indexOf(component) == unqualified {
		t.Fatal("non-default type merged into ordinary dependency")
	}
}

func TestBuildSpdxPreservesExplicitModuleOwnership(t *testing.T) {
	component := func(name string) model.Component {
		return model.Component{CompName: "com.mgtv.rc:" + name, CompVersion: "1.0-SNAPSHOT", EcoRepo: model.EcoRepo{Ecosystem: "maven"}}
	}
	aggregator, common, server, leaf := component("root"), component("common"), component("server"), component("library")
	commonDependency := common
	commonDependency.MavenType = "jar"
	task := &model.ScanTask{Modules: []model.Module{
		{Project: &aggregator},
		{Project: &common, Dependencies: []model.DependencyItem{{Component: leaf, DependencyRelation: model.DependencyRelationDirect}}},
		{Project: &server, Dependencies: []model.DependencyItem{{Component: commonDependency, DependencyRelation: model.DependencyRelationDirect, Dependencies: []model.DependencyItem{{Component: leaf}}}}},
	}}
	var document struct {
		Packages []struct {
			ID   string `json:"SPDXID"`
			Name string `json:"name"`
		} `json:"packages"`
		Relationships []struct {
			From string `json:"spdxElementId"`
			To   string `json:"relatedSpdxElement"`
			Type string `json:"relationshipType"`
		} `json:"relationships"`
	}
	if err := json.Unmarshal(BuildSpdx(task), &document); err != nil {
		t.Fatal(err)
	}
	described := map[string]bool{}
	for _, edge := range document.Relationships {
		if edge.Type == "DESCRIBES" {
			described[edge.To] = true
		}
	}
	ids, roots := map[string]string{}, map[string]string{}
	for _, pkg := range document.Packages {
		if described[pkg.ID] {
			roots[pkg.Name] = pkg.ID
		} else {
			ids[pkg.Name] = pkg.ID
		}
	}
	if len(document.Packages) != 5 {
		t.Fatalf("packages = %+v, want three source roots and two consumed artifacts", document.Packages)
	}
	want := map[string]bool{
		"SPDXRef-DOCUMENT/DESCRIBES/" + roots["root"]:     true,
		"SPDXRef-DOCUMENT/DESCRIBES/" + roots["common"]:   true,
		"SPDXRef-DOCUMENT/DESCRIBES/" + roots["server"]:   true,
		roots["common"] + "/DEPENDS_ON/" + ids["library"]: true,
		roots["server"] + "/DEPENDS_ON/" + ids["common"]:  true,
		ids["common"] + "/DEPENDS_ON/" + ids["library"]:   true,
	}
	for _, edge := range document.Relationships {
		key := edge.From + "/" + edge.Type + "/" + edge.To
		if !want[key] {
			t.Errorf("unexpected relationship %s", key)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Errorf("missing relationships: %v", want)
	}
}
