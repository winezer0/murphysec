package sca_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/sca"
)

func TestLocalScanAndExportDoNotUseAuditServer(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "unexpected remote audit", http.StatusForbidden)
	}))
	defer server.Close()
	t.Setenv("MPS_CLI_SERVER", server.URL)
	t.Setenv("API_TOKEN", "fixture-not-a-credential")
	t.Setenv("SCA_VERSION_DIRECTORY_OFFLINE", "true")
	path := t.TempDir()
	if err := os.WriteFile(filepath.Join(path, "go.mod"), []byte("module example.com/local\n\ngo 1.24.0\n\nrequire github.com/fatih/color v1.18.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := sca.Scan(context.Background(), sca.Options{Path: path, Build: model.BuildOff})
	if err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	if err := result.WriteSPDX(&output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "pkg:golang/github.com/fatih/color@v1.18.0") {
		t.Fatal("local dependency missing from export")
	}
	if requests.Load() != 0 {
		t.Fatalf("audit requests = %d", requests.Load())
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
	result, err := sca.Scan(nil, sca.Options{Path: path, Build: model.BuildOff})
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if result.ProjectPath == "" || result.Modules == nil {
		t.Fatalf("Scan() result = %+v, want normalized path and non-nil modules", result)
	}
}

func TestScanMavenExposesProjectRootWithoutDependencies(t *testing.T) {
	path := t.TempDir()
	if err := os.WriteFile(filepath.Join(path, "pom.xml"), []byte(`<project><modelVersion>4.0.0</modelVersion><groupId>fixture</groupId><artifactId>root</artifactId><version>1</version><packaging>pom</packaging></project>`), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := sca.Scan(context.Background(), sca.Options{Path: path, Build: model.BuildOff})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Modules) != 1 {
		t.Fatalf("modules = %+v", result.Modules)
	}
	project := result.Modules[0].Project
	if project == nil || project.CompName != "fixture:root" || project.CompVersion != "1" || project.Ecosystem != "maven" {
		t.Fatalf("project root = %+v", project)
	}
	data, err := result.MarshalSPDX()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"DESCRIBES"`) || !strings.Contains(string(data), "pkg:maven/fixture/root@1") {
		t.Fatalf("project missing from SPDX: %s", data)
	}
}

func TestScanGoModuleWithoutUI(t *testing.T) {
	path := t.TempDir()
	goMod := "module example.com/scan\n\ngo 1.24.0\n\nrequire github.com/fatih/color v1.18.0\n"
	if err := os.WriteFile(filepath.Join(path, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatal(err)
	}

	result, err := sca.Scan(context.Background(), sca.Options{Path: path, Build: model.BuildOff})
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if result == nil {
		t.Fatal("Scan() result = nil, want a local dependency inventory")
	}
	found := false
	for _, module := range result.Modules {
		for _, component := range module.ComponentList() {
			if component.CompName == "github.com/fatih/color" && component.CompVersion == "v1.18.0" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("Scan() modules = %#v, want github.com/fatih/color@v1.18.0", result.Modules)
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
