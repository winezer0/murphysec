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
	"testing"

	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/sca"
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
	result, err := sca.Scan(nil, sca.Options{Path: path, Build: model.BuildOff})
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

func TestAuditRunsTheFullClientFlow(t *testing.T) {
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.URL.Path)
		switch r.URL.Path {
		case "/platform3/v3/client/create_subtask":
			_, _ = w.Write([]byte(`{"task_id":"task-1","subtask_id":"subtask-1","projects_name":"demo"}`))
		case "/platform3/v3/client/upload_data", "/platform3/v3/client/start_check":
			w.WriteHeader(http.StatusOK)
		case "/platform3/v3/client/result":
			_, _ = w.Write([]byte(`{"complete":true,"subtask_id":"subtask-1"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := sca.NewClient(sca.Config{Token: "test-token", ServerURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.Audit(context.Background(), sca.Options{Path: t.TempDir(), Build: model.BuildOff})
	if err != nil {
		t.Fatalf("Audit() error = %v", err)
	}
	if result.TaskID != "task-1" || result.SubtaskID != "subtask-1" || result.Audit == nil {
		t.Fatalf("Audit() result = %+v", result)
	}
	want := []string{
		"/platform3/v3/client/create_subtask",
		"/platform3/v3/client/upload_data",
		"/platform3/v3/client/start_check",
		"/platform3/v3/client/result",
	}
	if strings.Join(calls, ",") != strings.Join(want, ",") {
		t.Fatalf("API calls = %v, want %v", calls, want)
	}
}
