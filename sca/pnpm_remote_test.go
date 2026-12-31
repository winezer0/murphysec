package sca_test

import (
	"fmt"
	"github.com/winezer0/murphysec/v4/model"
	"github.com/winezer0/murphysec/v4/sca"
	"github.com/winezer0/scago/inventory"
	"github.com/winezer0/scago/npmsource"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSDKPnpmRemoteSourcesNeverDownload(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	source := server.URL + "/xlsx@999.0.0.tgz"
	for _, major := range []int{5, 6, 9} {
		for _, tc := range []struct {
			name, metadata string
			unresolved     bool
		}{
			{"locked", "name: fixture, version: 0.20.3,", false},
			{"missing", "", true},
			{"invalid-version", "version: '^0.20.3',", true},
			{"conflict", "name: different, version: 0.20.3,", true},
		} {
			t.Run(fmt.Sprintf("v%d/%s", major, tc.name), func(t *testing.T) {
				root := t.TempDir()
				lock := strings.ReplaceAll(localLock(major, tc.metadata, true), "file:vendor/renamed_pkg@build.tgz", source)
				if err := os.WriteFile(filepath.Join(root, "pnpm-lock.yaml"), []byte(lock), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, "package.json"), []byte(`{"name":"app","version":"1.0.0"}`), 0600); err != nil {
					t.Fatal(err)
				}
				result, err := sca.Scan(t.Context(), sca.Options{Path: root, Build: model.BuildOff, SkipSkillScan: true})
				if err != nil {
					t.Fatal(err)
				}
				docResult, err := result.InventoryResult()
				doc := docResult.Document
				if err != nil {
					t.Fatal(err)
				}
				if err := inventory.ValidateReferences(doc); err != nil {
					t.Fatal(err)
				}
				found := false
				for _, c := range doc.Components {
					if c.Name != "fixture" {
						continue
					}
					found = true
					if c.DeclaredVersion != source || c.Context[npmsource.ContextSource] != source {
						t.Fatalf("source lost %+v", c)
					}
					if tc.unresolved {
						if c.Version != "" || len(doc.Diagnostics) == 0 {
							t.Fatalf("unresolved source invented identity %+v", c)
						}
					} else if c.Version != "0.20.3" || c.VersionSource != npmsource.VersionSourceRemoteLockfile {
						t.Fatalf("remote identity %+v", c)
					}
				}
				if !found || len(doc.Components) != 2 {
					t.Fatalf("unrelated components lost %+v", doc.Components)
				}
			})
		}
	}
	if requests.Load() != 0 {
		t.Fatalf("downloaded remote archive %d times", requests.Load())
	}
}
