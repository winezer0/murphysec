package scan

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/winezer0/murphysec/v3/cmd/murphy/internal/common"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/sca"
	"github.com/winezer0/scago/inventory"
)

func TestResultOutputMatchesSDK(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(map[bool]string{false: "unknown coverage", true: "partial failure"}[failed], func(t *testing.T) {
			native := &sca.Result{Modules: []model.Module{{ModulePath: "pom.xml", Dependencies: []model.DependencyItem{
				{Component: model.Component{CompName: "example:library", CompVersion: "1", EcoRepo: model.EcoRepo{Ecosystem: "maven"}}, DependencyRelation: model.DependencyRelationDirect},
			}}}}
			if failed {
				native.Error = errors.New("metadata unavailable")
			}
			want, err := native.InventoryResult()
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "result.json")
			output := outputOptions{path: path, format: common.SBOMFormatFlag{Format: inventory.FormatResultJSON}}
			if err := output.print(context.Background(), native); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var got inventory.Result
			if err := json.Unmarshal(data, &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("CLI differs from SDK: got %+v want %+v", got, want)
			}
			if got.Status != inventory.StatusPartial || len(got.Document.Components) != 1 {
				t.Fatalf("lost outcome: %+v", got)
			}
		})
	}
}
