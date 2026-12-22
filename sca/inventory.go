package sca

import (
	"errors"
	"github.com/winezer0/murphysec/v3/inspector"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/scago/inventory"
)

// Inventory returns the common inventory with all native declaration evidence.
func (result *Result) Inventory() (inventory.Document, error) {
	if result == nil {
		return inventory.Document{}, errors.New("sca: result is nil")
	}
	document, err := inspector.BuildInventory(&model.ScanTask{ProjectPath: result.ProjectPath, Modules: result.Modules})
	for _, warning := range result.Warnings {
		document.Diagnostics = append(document.Diagnostics, warning.Diagnostic())
	}
	return document, err
}

// MarshalInventory serializes the same evidence used by the SDK and CLI.
func (result *Result) MarshalInventory() ([]byte, error) {
	document, err := result.Inventory()
	if err != nil {
		return nil, err
	}
	return inventory.Marshal(document)
}
