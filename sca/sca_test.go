package sca_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/winezer0/murphysec/model"
	"github.com/winezer0/murphysec/sca"
)

func TestNewClientRequiresToken(t *testing.T) {
	if _, err := sca.NewClient(sca.Config{}); !errors.Is(err, sca.ErrMissingToken) {
		t.Fatalf("NewClient() error = %v, want %v", err, sca.ErrMissingToken)
	}
}

func TestScanRejectsNonDirectoryPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "project.txt")
	if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := sca.Scan(nil, sca.Options{Path: path}); !errors.Is(err, sca.ErrInvalidPath) {
		t.Fatalf("Scan() error = %v, want %v", err, sca.ErrInvalidPath)
	}
}

func TestScanEmptyDirectory(t *testing.T) {
	path := t.TempDir()
	result, err := sca.Scan(nil, sca.Options{Path: path, NoBuild: true})
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if result.ProjectPath == "" || result.Modules == nil {
		t.Fatalf("Scan() result = %+v, want normalized path and non-nil modules", result)
	}
	if result.Audit != nil {
		t.Fatalf("Scan() Audit = %+v, want nil for offline scan", result.Audit)
	}
}

func TestMarshalSPDX(t *testing.T) {
	result := &sca.Result{Modules: []model.Module{{
		Dependencies: []model.DependencyItem{{Component: model.Component{
			CompName:    "lodash",
			CompVersion: "4.17.21",
			EcoRepo:     model.EcoRepo{Ecosystem: "npm"},
		}}},
	}}}

	data, err := result.MarshalSPDX()
	if err != nil {
		t.Fatalf("MarshalSPDX() error = %v", err)
	}
	if !json.Valid(data) {
		t.Fatalf("MarshalSPDX() returned invalid JSON: %s", data)
	}
}
