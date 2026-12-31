package sca_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/sca"
	"github.com/winezer0/scago/inventory"
	"github.com/winezer0/scago/sbom"
)

func TestSDKNPMLockfileRetainsSharedSubgraphAndCycle(t *testing.T) {
	for _, version := range []int{2, 3} {
		for _, cycle := range []bool{false, true} {
			t.Run(fmt.Sprintf("v%d/cycle=%v", version, cycle), func(t *testing.T) {
				root := t.TempDir()
				leaf := `{"version":"1.0.0"}`
				if cycle {
					leaf = `{"version":"1.0.0","dependencies":{"shared":"1.0.0"}}`
				}
				lock := fmt.Sprintf(`{"name":"app","version":"1.0.0","lockfileVersion":%d,"packages":{"":{"dependencies":{"a":"1.0.0","b":"1.0.0"}},"node_modules/a":{"version":"1.0.0","dependencies":{"shared":"^1"}},"node_modules/b":{"version":"1.0.0","dependencies":{"shared":">=1"}},"node_modules/shared":{"version":"1.0.0","dependencies":{"leaf":"1.0.0"}},"node_modules/leaf":%s}}`, version, leaf)
				for name, body := range map[string]string{"package.json": `{"name":"app","version":"1.0.0","dependencies":{"a":"1.0.0","b":"1.0.0"}}`, "package-lock.json": lock} {
					if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0600); err != nil {
						t.Fatal(err)
					}
				}
				result, err := sca.Scan(context.Background(), sca.Options{Path: root, Build: model.BuildOff, SkipSkillScan: true})
				if err != nil {
					t.Fatal(err)
				}
				documentResult, err := result.InventoryResult()
				document := documentResult.Document
				if err != nil {
					t.Fatal(err)
				}
				verifyNPMSharedGraph(t, document, cycle)
				verifyNPMParentDeclarations(t, document)
				data, err := sbom.MarshalCycloneDX(document)
				if err != nil {
					t.Fatal(err)
				}
				parsed, err := sbom.Parse(data, "", "", 0, 0)
				if err != nil {
					t.Fatal(err)
				}
				verifyNPMSharedGraph(t, parsed.Document, cycle)
			})
		}
	}
}

func verifyNPMParentDeclarations(t *testing.T, document inventory.Document) {
	t.Helper()
	names := make(map[string]string)
	declarations := make(map[string]string)
	for _, component := range document.Components {
		for _, node := range document.Nodes {
			if node.ComponentID == component.ID {
				names[node.ID] = component.Name
			}
		}
		for _, declaration := range component.Declarations {
			declarations[declaration.ID] = declaration.Version
		}
	}
	checked := 0
	for _, relation := range document.Relations {
		want := map[string]string{"a": "^1", "b": ">=1"}[names[relation.From]]
		if names[relation.To] != "shared" || want == "" {
			continue
		}
		if len(relation.DeclarationIDs) != 1 || declarations[relation.DeclarationIDs[0]] != want {
			t.Fatalf("shared node mixed different parents' declarations: %+v", relation)
		}
		checked++
	}
	if checked != 2 {
		t.Fatalf("missing shared-node parent declarations: checked=%d", checked)
	}
}

func TestSDKNPMLockfileKeepsDifferentInstallationsSeparate(t *testing.T) {
	root := t.TempDir()
	const lock = `{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{"":{"dependencies":{"a":"1.0.0","b":"1.0.0"}},"node_modules/a":{"version":"1.0.0","dependencies":{"shared":"1.0.0"}},"node_modules/b":{"version":"1.0.0","dependencies":{"shared":"1.0.0"}},"node_modules/shared":{"version":"1.0.0","dependencies":{"leaf":"1.0.0"}},"node_modules/leaf":{"version":"1.0.0"},"node_modules/b/node_modules/shared":{"version":"1.0.0","dependencies":{"leaf":"2.0.0"}},"node_modules/b/node_modules/leaf":{"version":"2.0.0"}}}`
	for name, body := range map[string]string{"package.json": `{"name":"app","version":"1.0.0","dependencies":{"a":"1.0.0","b":"1.0.0"}}`, "package-lock.json": lock} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := sca.Scan(context.Background(), sca.Options{Path: root, Build: model.BuildOff, SkipSkillScan: true})
	if err != nil {
		t.Fatal(err)
	}
	documentResult, err := result.InventoryResult()
	document := documentResult.Document
	if err != nil {
		t.Fatal(err)
	}
	components := make(map[string]inventory.Component)
	for _, component := range document.Components {
		components[component.ID] = component
	}
	nodes := make(map[string]inventory.Component)
	shared := 0
	for _, node := range document.Nodes {
		nodes[node.ID] = components[node.ComponentID]
		if nodes[node.ID].Name == "shared" {
			shared++
		}
	}
	if shared != 2 {
		t.Fatalf("different installation paths collapsed: shared nodes=%d", shared)
	}
	edges := make(map[string][]string)
	for _, relation := range document.Relations {
		edges[relation.From] = append(edges[relation.From], relation.To)
	}
	for id, component := range nodes {
		if component.Name != "a" && component.Name != "b" {
			continue
		}
		want := map[string]string{"a": "1.0.0", "b": "2.0.0"}[component.Name]
		if len(edges[id]) != 1 || len(edges[edges[id][0]]) != 1 {
			t.Fatalf("%s lost its installed subtree", component.Name)
		}
		for _, middle := range edges[id] {
			for _, target := range edges[middle] {
				if nodes[target].Name != "leaf" || nodes[target].Version != want {
					t.Fatalf("%s adopted another installation's children: %+v", component.Name, nodes[target])
				}
			}
		}
	}
}

func verifyNPMSharedGraph(t *testing.T, document inventory.Document, cycle bool) {
	t.Helper()
	if err := inventory.ValidateReferences(document); err != nil {
		t.Fatal(err)
	}
	components := make(map[string]string)
	for _, component := range document.Components {
		components[component.ID] = component.Name
	}
	names := make(map[string]string)
	edges := make(map[string][]string)
	for _, node := range document.Nodes {
		names[node.ID] = components[node.ComponentID]
	}
	for _, relation := range document.Relations {
		edges[relation.From] = append(edges[relation.From], relation.To)
	}
	for _, branch := range []string{"a", "b"} {
		reachable := make(map[string]bool)
		var queue []string
		for id, name := range names {
			if name == branch {
				queue = append(queue, id)
			}
		}
		for len(queue) > 0 {
			id := queue[0]
			queue = queue[1:]
			if reachable[id] {
				continue
			}
			reachable[id] = true
			queue = append(queue, edges[id]...)
		}
		found := false
		for id := range reachable {
			found = found || names[id] == "leaf"
		}
		if !found {
			t.Fatalf("%s lost its path through shared to leaf", branch)
		}
	}
	if len(document.Nodes) != 5 {
		t.Fatalf("shared graph was expanded into duplicate subtrees: nodes=%d", len(document.Nodes))
	}
	if cycle {
		found := false
		for from, targets := range edges {
			for _, to := range targets {
				found = found || names[from] == "leaf" && names[to] == "shared"
			}
		}
		if !found {
			t.Fatal("cycle-closing dependency edge was lost")
		}
	}
}
