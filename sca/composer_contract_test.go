package sca_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/winezer0/murphysec/v4/model"
	"github.com/winezer0/murphysec/v4/sca"
	"github.com/winezer0/scago/inventory"
)

func TestComposerSDKKeepsManifestEdgesAndLockfileConstraints(t *testing.T) {
	for _, manifest := range []bool{true, false} {
		name := "lockfile-only"
		if manifest {
			name = "manifest-and-lockfile"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{
				"composer.lock": `{"packages":[{"name":"vendor/left","version":"1.0.0","require":{"vendor/shared":"^1"}},{"name":"vendor/right","version":"2.0.0","require":{"vendor/shared":">=1"}},{"name":"vendor/shared","version":"1.5.0"}]}`,
			}
			if manifest {
				files["composer.json"] = `{"name":"example/app","require":{"vendor/left":"^1","vendor/right":"^2"}}`
			}
			for name, body := range files {
				if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			native, err := sca.Scan(t.Context(), sca.Options{Path: root, Build: model.BuildOff, Offline: true, SkipSkillScan: true})
			if err != nil {
				t.Fatal(err)
			}
			result, err := native.InventoryResult()
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			var read inventory.Result
			if err := json.Unmarshal(encoded, &read); err != nil {
				t.Fatal(err)
			}
			if len(inventory.ForMatching(read.Document).Components) != 3 || len(read.Document.Decisions) != 0 {
				t.Fatalf("lost candidates or invented mediation: %+v", read.Document)
			}
			if read.Status != inventory.StatusPartial {
				t.Fatalf("unreported native coverage became %s", read.Status)
			}
			direct, constraints := 0, map[string]bool{}
			for _, node := range read.Document.Nodes {
				if node.Directness == inventory.DirectnessDirect {
					direct++
				}
			}
			wantDirect := 0
			if manifest {
				wantDirect = 2
			}
			if direct != wantDirect {
				t.Fatalf("direct=%d want=%d", direct, wantDirect)
			}
			for _, c := range read.Document.Components {
				if c.PURL != "pkg:composer/vendor/shared@1.5.0" {
					continue
				}
				for _, d := range c.Declarations {
					if d.Version == "" {
						continue
					}
					constraints[d.Version] = true
					if len(d.Evidence) != 1 || d.Evidence[0].Kind != inventory.EvidenceLockfile || d.Evidence[0].Location == nil || filepath.Base(d.Evidence[0].Location.Path) != "composer.lock" || d.Evidence[0].EdgeID == "" {
						t.Fatalf("incorrect declaration evidence: %+v", d)
					}
				}
			}
			if !constraints["^1"] || !constraints[">=1"] {
				t.Fatalf("constraints=%v", constraints)
			}
		})
	}
}
