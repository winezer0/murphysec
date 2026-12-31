package sca_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/winezer0/murphysec/v4/model"
	"github.com/winezer0/murphysec/v4/sca"
	"github.com/winezer0/scago/inventory"
	"github.com/winezer0/scago/sbom"
)

func TestInventoryResultRetainsNativeScanCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	native, scanErr := sca.Scan(ctx, sca.Options{Path: t.TempDir(), Build: model.BuildOff, Offline: true, SkipSkillScan: true})
	if native == nil || !errors.Is(scanErr, context.Canceled) || !errors.Is(native.Error, scanErr) {
		t.Fatalf("scan outcome not retained: %+v %v", native, scanErr)
	}
	published, err := native.InventoryResult()
	if err != nil || published.Status != inventory.StatusFailed {
		t.Fatalf("cancelled publication: %+v %v", published, err)
	}
}

func TestInventoryResultPreservesCandidatesAndProducerFailures(t *testing.T) {
	for _, test := range []struct {
		name          string
		facts, failed bool
		status        string
	}{
		{"success with unknown coverage", true, false, inventory.StatusPartial},
		{"partial failure", true, true, inventory.StatusPartial},
		{"failed empty", false, true, inventory.StatusFailed},
	} {
		t.Run(test.name, func(t *testing.T) {
			native := &sca.Result{}
			if test.failed {
				native.Error = errors.New("metadata unavailable")
			}
			if test.facts {
				native.Modules = []model.Module{{ModulePath: "pom.xml", Dependencies: []model.DependencyItem{
					{Component: model.Component{CompName: "g:library", CompVersion: "1", EcoRepo: model.EcoRepo{Ecosystem: "maven"}}, DevOnly: true, DependencyRelation: model.DependencyRelationDirect},
					{Component: model.Component{CompName: "g:unresolved", EcoRepo: model.EcoRepo{Ecosystem: "maven"}}},
				}}}
			}
			result, err := native.InventoryResult()
			if err != nil || result.Status != test.status {
				t.Fatalf("publication: %+v %v", result, err)
			}
			data, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			var read inventory.Result
			if err := json.Unmarshal(data, &read); err != nil {
				t.Fatal(err)
			}
			if read.Document.Resolution != nil || read.Document.Analysis != nil {
				t.Fatal("invented native resolver metadata")
			}
			if test.facts {
				parsed, err := sbom.Validate(read.Document)
				if err != nil || parsed.Scannable != 1 || len(parsed.Unscannable) != 1 || len(inventory.ForMatching(parsed.Document).Components) != 1 {
					t.Fatalf("lost default development candidate or unresolved identity: %+v %v", parsed, err)
				}
			}
		})
	}
	var native *sca.Result
	failed, err := native.InventoryResult()
	if err != nil || failed.Status != inventory.StatusFailed {
		t.Fatalf("nil publication: %+v %v", failed, err)
	}
}
