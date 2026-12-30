package sca

import (
	"errors"
	"github.com/winezer0/murphysec/v3/inspector"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/scago/inventory"
	"reflect"
)

// Inventory returns the common inventory with all native declaration evidence.
func (result *Result) Inventory() (inventory.Document, error) {
	if result == nil {
		return inventory.Document{}, errors.New("sca: result is nil")
	}
	document, err := inspector.BuildInventory(&model.ScanTask{ProjectPath: result.ProjectPath, Modules: result.Modules})
	occurrences := diagnosticOccurrences(document)
	for _, warning := range result.Warnings {
		diagnostic := warning.Diagnostic()
		if warning.Attached && representedDiagnostic(document.Diagnostics, diagnostic) {
			continue
		}
		diagnostic.Occurrences = occurrences[warning.DependencyID]
		diagnostic.AttributionComplete = len(diagnostic.Occurrences) > 0
		// ComponentRef in a native warning is a scan-local reference, not a
		// common component identity. The occurrence carries the resolved link.
		diagnostic.ComponentRef = ""
		document.Diagnostics = append(document.Diagnostics, diagnostic)
	}
	document.Diagnostics = inventory.AggregateDiagnostics(document.Diagnostics)
	return document, err
}

// InventoryResult publishes native facts with execution and coverage diagnostics.
// Legacy results do not establish discovery/resolution coverage. Unknown coverage
// remains partial; producer errors are retained without dropping usable facts.
// The returned error describes an invalid contract, not a retained scan failure.
func (result *Result) InventoryResult() (inventory.Result, error) {
	document, err := result.Inventory()
	var scanErr error
	if result != nil {
		scanErr = result.Error
	}
	return inventory.NewResult(document, inventory.Execution{Error: errors.Join(scanErr, err)})
}

func representedDiagnostic(diagnostics []inventory.Diagnostic, subject inventory.Diagnostic) bool {
	for _, diagnostic := range diagnostics {
		diagnostic.Occurrences, diagnostic.OccurrenceCount, diagnostic.AttributionComplete = nil, 0, false
		if reflect.DeepEqual(diagnostic, subject) {
			return true
		}
	}
	return false
}

func diagnosticOccurrences(document inventory.Document) map[string][]inventory.DiagnosticOccurrence {
	declarations := make(map[string]inventory.Declaration)
	for _, component := range document.Components {
		for _, declaration := range component.Declarations {
			if previous, exists := declarations[declaration.NodeID]; !exists || previous.Scope == inventory.ScopeDevelopment {
				declarations[declaration.NodeID] = declaration
			}
		}
	}
	result := make(map[string][]inventory.DiagnosticOccurrence)
	for _, node := range document.Nodes {
		if node.DiagnosticRef != "" {
			declaration := declarations[node.ID]
			result[node.DiagnosticRef] = append(result[node.DiagnosticRef], inventory.DiagnosticOccurrence{ComponentRef: node.ComponentID, NodeRef: node.ID, DeclarationRef: declaration.ID, Module: node.Context["module"], Scope: declaration.Scope, DeclaredScope: declaration.DeclaredScope, EffectiveScope: declaration.EffectiveScope, Evidence: node.Evidence})
		}
	}
	return result
}

// MarshalInventory serializes the same evidence used by the SDK and CLI.
func (result *Result) MarshalInventory() ([]byte, error) {
	document, err := result.Inventory()
	if err != nil {
		return nil, err
	}
	return inventory.Marshal(document)
}
