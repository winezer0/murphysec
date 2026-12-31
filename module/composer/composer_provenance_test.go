package composer

import (
	"github.com/winezer0/murphysec/v4/model"
	"github.com/winezer0/scago/inventory"
	"testing"
)

func TestComposerConstraintsAndOccurrences(t *testing.T) {
	packages, err := parseComposerLock([]byte(`{"packages":[{"name":"vendor/left","version":"1.0.0","require":{"vendor/shared":"^1"}},{"name":"vendor/right","version":"2.0.0","require":{"vendor/shared":">=1"}},{"name":"vendor/shared","version":"1.5.0"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	locked := map[string]Package{}
	for _, p := range packages {
		p.Source.Location = &inventory.Location{Path: "composer.lock", LineBase: -1, ColumnBase: -1}
		locked[p.Name] = p
	}
	source := inventory.Reference{Kind: inventory.EvidenceManifest, Location: &inventory.Location{Path: "composer.json", LineBase: -1, ColumnBase: -1}}
	left := _buildDepTree(locked, map[string]struct{}{}, "vendor/left", "^1", source)
	right := _buildDepTree(locked, map[string]struct{}{}, "vendor/right", "^2", source)
	if left.DeclaredVersion != "^1" || left.CompVersion != "1.0.0" {
		t.Fatalf("root: %+v", left)
	}
	if left.Dependencies[0].DeclaredVersion != "^1" || right.Dependencies[0].DeclaredVersion != ">=1" {
		t.Fatal("incoming constraints were lost")
	}

	for _, node := range []*model.DependencyItem{&left.Dependencies[0], &right.Dependencies[0]} {
		if node.Declaration == nil || len(node.Declaration.Evidence) != 1 {
			t.Fatal("native declaration missing")
		}
		ref := node.Declaration.Evidence[0]
		if ref.Kind != inventory.EvidenceLockfile || ref.Location.Path != "composer.lock" {
			t.Fatalf("source=%+v", ref)
		}
	}
}
