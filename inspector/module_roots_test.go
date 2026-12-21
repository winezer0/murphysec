package inspector

import (
	"encoding/json"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
)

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
	ids := map[string]string{}
	for _, pkg := range document.Packages {
		ids[pkg.Name] = pkg.ID
	}
	if len(document.Packages) != 4 {
		t.Fatalf("packages = %+v, want three roots and one library", document.Packages)
	}
	want := map[string]bool{
		"SPDXRef-DOCUMENT/DESCRIBES/" + ids["root"]:     true,
		"SPDXRef-DOCUMENT/DESCRIBES/" + ids["common"]:   true,
		"SPDXRef-DOCUMENT/DESCRIBES/" + ids["server"]:   true,
		ids["common"] + "/DEPENDS_ON/" + ids["library"]: true,
		ids["server"] + "/DEPENDS_ON/" + ids["common"]:  true,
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
