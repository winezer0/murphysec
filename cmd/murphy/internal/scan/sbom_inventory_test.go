package scan

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/winezer0/murphysec/v3/cmd/murphy/internal/common"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/sca"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/scago/inventory"
)

func TestInventoryOutputPreservesSDKDiagnosticAttribution(t *testing.T) {
	for _, name := range []string{"attached repeated profile", "node warning", "task coverage", "build policy", "graph-neutral profile"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			warning := scanerr.Param{Kind: scanerr.KindMavenProfileActivationUnknown, Content: "target JDK unknown", POM: "parent.pom", Profile: "java17", UnknownConditions: []string{"jdk"}, DependencyID: "runtime"}
			task := &model.ScanTask{ProjectPath: root, Modules: []model.Module{{ModulePath: "pom.xml", PackageManager: "maven", Dependencies: []model.DependencyItem{
				{DiagnosticID: "runtime", Component: model.Component{CompName: "example:runtime", CompVersion: "1", EcoRepo: model.EcoRepo{Ecosystem: "maven"}}, DependencyRelation: model.DependencyRelationDirect, MavenScope: "compile"},
				{DiagnosticID: "test", Component: model.Component{CompName: "example:test", CompVersion: "1", EcoRepo: model.EcoRepo{Ecosystem: "maven"}}, DependencyRelation: model.DependencyRelationDirect, MavenScope: "test", DevOnly: true},
			}}}}
			warnings := []scanerr.Param{warning}
			switch name {
			case "attached repeated profile":
				warning.Attached = true
				warning.DependencyID = ""
				warnings = nil
				for i := range task.Modules[0].Dependencies {
					task.Modules[0].Dependencies[i].Diagnostics = []inventory.Diagnostic{warning.Diagnostic()}
					warnings = append(warnings, warning, warning)
				}
			case "task coverage":
				warnings = []scanerr.Param{{Kind: scanerr.KindInspectorFailed, Content: "metadata missing"}}
			case "graph-neutral profile":
				warning.Information = true
				warnings = []scanerr.Param{warning}
			case "build policy":
				warnings = []scanerr.Param{{Kind: scanerr.KindBuildDisabled, Content: "build disabled"}}
			}
			result := &sca.Result{ProjectPath: root, Modules: task.Modules, Warnings: warnings}
			wantResult, err := result.InventoryResult()
			want := wantResult.Document
			want.Diagnostics = wantResult.AllDiagnostics()
			if err != nil {
				t.Fatal(err)
			}
			ctx := scanerr.WithCtx(context.Background())
			for _, warning := range warnings {
				scanerr.Add(ctx, warning)
			}
			path := filepath.Join(root, "inventory.json")
			output := outputOptions{path: path, format: common.SBOMFormatFlag{Format: inventory.FormatJSON}}
			if err := output.print(ctx, result); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			got, err := inventory.Unmarshal(data)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.Diagnostics, want.Diagnostics) {
				t.Fatalf("CLI diagnostics differ from SDK: got %+v, want %+v", got.Diagnostics, want.Diagnostics)
			}
			if err := inventory.ValidateReferences(got); err != nil {
				t.Fatal(err)
			}
			if len(got.Diagnostics) != 2 {
				t.Fatalf("expected one aggregated diagnostic and unknown coverage, got %d", len(got.Diagnostics))
			}
			var diagnostic inventory.Diagnostic
			for _, item := range got.Diagnostics {
				if item.Code != inventory.DiagnosticCoverageUnknown {
					diagnostic = item
				}
			}
			if name == "attached repeated profile" && (!diagnostic.AttributionComplete || len(diagnostic.Occurrences) != 2) {
				t.Fatalf("lost independent runtime/test occurrences: %+v", diagnostic)
			}
			if (name == "build policy" || name == "graph-neutral profile") && diagnostic.Incomplete() {
				t.Fatal("build policy alone became a coverage gap")
			}
		})
	}
}
