package maven

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
)

const nativeSharedGraph = `{"artifacts":[
{"groupId":"fixture","artifactId":"root","version":"1","types":["pom"]},
{"groupId":"fixture","artifactId":"tests","version":"1","scopes":["test"],"types":["jar"]},
{"groupId":"fixture","artifactId":"prod","version":"1","scopes":["compile"],"types":["jar"]},
{"groupId":"fixture","artifactId":"shared","version":"2","scopes":["compile"],"types":["jar"]},
{"groupId":"fixture","artifactId":"tail","version":"1","scopes":["compile"],"types":["jar"]}],
"dependencies":[{"numericFrom":0,"numericTo":1},{"numericFrom":0,"numericTo":2},{"numericFrom":1,"numericTo":3},{"numericFrom":3,"numericTo":4}]}`

func decodeNativeFixture(t *testing.T, data string) PluginGraphOutput {
	t.Helper()
	var graph PluginGraphOutput
	if err := json.Unmarshal([]byte(data), &graph); err != nil {
		t.Fatal(err)
	}
	return graph
}

func appendNativeEdge(t *testing.T, graph *PluginGraphOutput, edge string) {
	t.Helper()
	graph.Dependencies = append(graph.Dependencies, graph.Dependencies[0])
	if err := json.Unmarshal([]byte(edge), &graph.Dependencies[len(graph.Dependencies)-1]); err != nil {
		t.Fatal(err)
	}
}

func nativeProduction(tree *Dependency) map[string]string {
	result := map[string]string{}
	var visit func(Dependency, bool)
	visit = func(d Dependency, test bool) {
		test = test || d.Scope == scopeTest
		if !test {
			result[d.ArtifactId] = d.Version
		}
		for _, child := range d.Children {
			visit(child, test)
		}
	}
	visit(*tree, false)
	return result
}

func TestNativeGraphRestoresProductionPaths(t *testing.T) {
	for _, scopes := range [][]string{{scopeTest, scopeCompile}, {scopeCompile, scopeTest}} {
		t.Run(scopes[0], func(t *testing.T) {
			selected := decodeNativeFixture(t, nativeSharedGraph)
			detailed := decodeNativeFixture(t, nativeSharedGraph)
			detailed.Artifacts[3].Scopes = scopes
			appendNativeEdge(t, &detailed, `{"numericFrom":2,"numericTo":3,"resolution":"OMITTED_FOR_DUPLICATE"}`)
			tree, err := reconcilePluginGraphs(selected, detailed)
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]string{"root": "1", "prod": "1", "shared": "2", "tail": "1"}
			if got := nativeProduction(tree); !reflect.DeepEqual(got, want) {
				t.Fatalf("production=%v want=%v", got, want)
			}
			for _, child := range tree.Children {
				if child.nativeRelation != model.DependencyRelationEmptyStr {
					t.Fatal("verified graph contains detached fallback facts")
				}
				if child.ArtifactId == "prod" && (len(child.Children) != 1 || len(child.Children[0].Children) != 1) {
					t.Fatal("production path was not restored")
				}
			}
		})
	}
}

func TestNativeGraphRetainsSelectedFactsWhenPathsFail(t *testing.T) {
	selected := decodeNativeFixture(t, nativeSharedGraph)
	tree, err := reconcilePluginGraphs(selected, PluginGraphOutput{})
	if err == nil || tree == nil {
		t.Fatal("missing detailed output must retain selected facts and an error")
	}
	got := nativeProduction(tree)
	if got["shared"] != "2" || got["tail"] != "1" {
		t.Fatalf("runtime candidates lost: %v", got)
	}
	items := convDeps(tree.Children)
	for _, item := range items {
		if item.CompName == "fixture:shared" || item.CompName == "fixture:tail" {
			if item.DependencyRelation != model.DependencyRelationTransitive || len(item.Dependencies) != 0 {
				t.Fatalf("invented direct edge or children: %+v", item)
			}
		}
	}
}

func TestNativeGraphValidatesConflictVersionsAndDirectScope(t *testing.T) {
	selected := decodeNativeFixture(t, nativeSharedGraph)
	selected.Dependencies[2].NumericFrom = 2
	detailed := selected
	detailed.Dependencies = append(detailed.Dependencies[:0:0], selected.Dependencies...)
	appendNativeEdge(t, &detailed, `{"numericFrom":1,"numericTo":3,"resolution":"OMITTED_FOR_CONFLICT","version":"1"}`)
	tree, err := reconcilePluginGraphs(selected, detailed)
	if err != nil {
		t.Fatal(err)
	}
	if got := nativeProduction(tree); got["shared"] != "2" {
		t.Fatalf("selected version lost: %v", got)
	}
	for _, item := range convDeps(tree.Children) {
		if item.CompName == "fixture:tests" && (len(item.Dependencies) != 1 || item.Dependencies[0].DeclaredVersion != "1" || item.Dependencies[0].CompVersion != "2") {
			t.Fatal("conflict declaration was not retained")
		}
	}
	selected.Artifacts[3].Scopes = []string{scopeTest}
	selected.Artifacts[4].Scopes = []string{scopeTest}
	selected.Dependencies[2].NumericFrom = 0
	detailed = selected
	detailed.Dependencies = append(detailed.Dependencies[:0:0], selected.Dependencies...)
	appendNativeEdge(t, &detailed, `{"numericFrom":2,"numericTo":3,"resolution":"OMITTED_FOR_DUPLICATE"}`)
	tree, err = reconcilePluginGraphs(selected, detailed)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := nativeProduction(tree)["shared"]; ok {
		t.Fatal("direct test dependency promoted to production")
	}
}

func TestNativeGraphRejectsInvalidDetailsWithoutLosingCandidates(t *testing.T) {
	for _, mode := range []string{"version", "identity", "missing-edge", "new-direct", "cycle", "resolution"} {
		t.Run(mode, func(t *testing.T) {
			selected := decodeNativeFixture(t, nativeSharedGraph)
			detailed := decodeNativeFixture(t, nativeSharedGraph)
			switch mode {
			case "version":
				detailed.Artifacts[3].Version = "bad"
			case "identity":
				detailed.Artifacts[3].Classifiers = []string{"other"}
			case "missing-edge":
				detailed.Dependencies = detailed.Dependencies[:3]
			case "new-direct":
				appendNativeEdge(t, &detailed, `{"numericFrom":0,"numericTo":3}`)
			case "cycle":
				appendNativeEdge(t, &detailed, `{"numericFrom":4,"numericTo":3,"resolution":"OMITTED_FOR_DUPLICATE"}`)
			case "resolution":
				detailed.Dependencies[0].Resolution = "UNKNOWN"
			}
			tree, err := reconcilePluginGraphs(selected, detailed)
			if tree == nil || err == nil || nativeProduction(tree)["shared"] != "2" {
				t.Fatalf("invalid detail did not retain selected candidates: %v", err)
			}
		})
	}
}
