package composer

import (
	"testing"

	"github.com/winezer0/scago/inventory"
)

func TestPlatformRequirementsAreNotPackages(t *testing.T) {
	for _, name := range []string{"php", "php-64bit", "php-ipv6", "php-zts", "php-debug", "hhvm", "ext-json", "lib-curl", "composer", "composer-plugin-api", "composer-runtime-api"} {
		t.Run(name, func(t *testing.T) {
			// Even a concrete platform version is not an installed Packagist package.
			locked := map[string]Package{name: {Element: Element{Name: name, Version: "8.2.0"}}}
			if node := _buildDepTree(locked, map[string]struct{}{}, name, "^8", inventory.Reference{}); node != nil {
				t.Fatalf("platform requirement became a component: %+v", node)
			}
		})
	}
	for _, name := range []string{"vendor/php-64bit", "ext-vendor/library", "lib-vendor/library", "composer/library", "php-service"} {
		t.Run(name, func(t *testing.T) {
			if node := _buildDepTree(nil, map[string]struct{}{}, name, "^1", inventory.Reference{}); node == nil {
				t.Fatal("ordinary dependency was discarded")
			}
		})
	}
}

func TestTransitivePlatformRequirementRetainsConstraintAndSource(t *testing.T) {
	source := inventory.Reference{Kind: inventory.EvidenceLockfile, Location: &inventory.Location{Path: "composer.lock", LineBase: -1, ColumnBase: -1}}
	locked := map[string]Package{"vendor/library": {
		Element: Element{Name: "vendor/library", Version: "1.0.0"}, Source: source,
		Require: []Element{{Name: "php-64bit", Version: "^7.4 || ^8.0"}, {Name: "vendor/unresolved", Version: "^2"}},
	}}
	node := _buildDepTree(locked, map[string]struct{}{}, "vendor/library", "^1", inventory.Reference{})
	if len(node.Dependencies) != 1 || node.Dependencies[0].CompName != "vendor/unresolved" || node.Dependencies[0].DeclaredVersion != "^2" {
		t.Fatalf("ordinary unresolved dependency lost: %+v", node)
	}
	if len(node.UnpropagatedDeclarations) != 1 {
		t.Fatalf("platform declaration lost: %+v", node)
	}
	d := node.UnpropagatedDeclarations[0]
	if d.Version != "^7.4 || ^8.0" || d.Reason != composerPlatformReason || d.Disposition != inventory.DeclarationNotPropagated || d.Context[composerPlatformContext] != "php-64bit" || d.SubjectPURL != "" {
		t.Fatalf("declaration=%+v", d)
	}
	if len(d.Evidence) != 1 || d.Evidence[0].OriginalName != "php-64bit" || d.Evidence[0].Location.Path != "composer.lock" || d.Evidence[0].Kind != inventory.EvidenceLockfile {
		t.Fatalf("source=%+v", d.Evidence)
	}
}
