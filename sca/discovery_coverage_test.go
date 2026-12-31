package sca_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/winezer0/murphysec/v4/model"
	"github.com/winezer0/murphysec/v4/sca"
	"github.com/winezer0/murphysec/v4/scanerr"
	"github.com/winezer0/scago/inventory"
)

func TestDiscoveryDepthLimitRetainsKnownCandidates(t *testing.T) {
	for _, test := range []struct {
		name, skipped string
		deep          bool
	}{
		{name: "complete directory traversal"},
		{name: "depth limit", skipped: scanerr.KindDiscoveryDepthLimit, deep: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			for name, data := range map[string]string{
				"package.json":      `{"name":"app","version":"1.0.0","dependencies":{"lib":"1.0.0"}}`,
				"package-lock.json": `{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{"":{"dependencies":{"lib":"1.0.0"}},"node_modules/lib":{"version":"1.0.0"}}}`,
			} {
				if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if test.deep {
				path := root
				for i := 0; i < 17; i++ {
					path = filepath.Join(path, "nested")
					if err := os.Mkdir(path, 0700); err != nil {
						t.Fatal(err)
					}
				}
			}
			result, err := sca.Scan(context.Background(), sca.Options{Path: root, Build: model.BuildOff, Offline: true, SkipSkillScan: true})
			if err != nil {
				t.Fatal(err)
			}
			published, err := result.InventoryResult()
			if err != nil || published.Status != inventory.StatusPartial {
				t.Fatalf("publication: %+v %v", published, err)
			}
			if candidates := inventory.ForMatching(published.Document).Components; len(candidates) != 1 || candidates[0].Name != "lib" {
				t.Fatalf("known candidate lost: %+v", candidates)
			}
			seen := false
			for _, diagnostic := range published.AllDiagnostics() {
				if diagnostic.Code == scanerr.KindDiscoveryDepthLimit {
					seen = diagnostic.Incomplete()
				}
			}
			if seen != test.deep {
				t.Fatalf("depth diagnostic=%v want=%v", seen, test.deep)
			}
			data, err := json.Marshal(published)
			if err != nil {
				t.Fatal(err)
			}
			var read inventory.Result
			if err := json.Unmarshal(data, &read); err != nil || len(inventory.ForMatching(read.Document).Components) != 1 {
				t.Fatalf("result readback: %v %+v", err, read)
			}
		})
	}
}
