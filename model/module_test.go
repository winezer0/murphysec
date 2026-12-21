package model

import "testing"

func TestSourceOnlyModuleIsNotEmpty(t *testing.T) {
	if !(Module{}).IsZero() {
		t.Fatal("empty module must remain empty")
	}
	module := Module{Project: &Component{CompName: "fixture:aggregator", EcoRepo: EcoRepo{Ecosystem: "maven"}}}
	if module.IsZero() {
		t.Fatal("source-only aggregator must survive module emptiness checks")
	}
	if len(module.ComponentList()) != 0 {
		t.Fatal("source-only aggregator must not be an audited third-party component")
	}
}
