package npm

import (
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/scago/inventory"
	"testing"
)

func TestManifestOptionalPrecedenceAndSharedDevelopment(t *testing.T) {
	pkg, err := parsePkgFile([]byte(`{"dependencies":{"shared":"1.0.0","opt":"0.1.0"},"optionalDependencies":{"opt":"2.0.0"},"devDependencies":{"shared":"^1","dev":"3"}}`))
	if err != nil {
		t.Fatal(err)
	}
	m := model.Module{ModulePath: "app/package.json"}
	mergePackageJsonIntoModule(&m, pkg)
	if len(m.Dependencies) != 4 || len(m.Declarations) != 1 {
		t.Fatalf("module=%+v", m)
	}
	for _, d := range m.Dependencies {
		if d.CompVersion != "" || d.Declaration == nil || d.Declaration.Evidence[0].Location.Path != "app/package.json" {
			t.Fatalf("incorrect declaration: %+v", d)
		}
		if d.CompName == "opt" && (d.DeclaredVersion != "2.0.0" || d.DevOnly || !*d.Declaration.Optional) {
			t.Fatalf("optional precedence: %+v", d)
		}
		if d.CompName == "shared" && (d.DevOnly || d.DeclaredVersion != "1.0.0") {
			t.Fatalf("shared dependency: %+v", d)
		}
	}
	if d := m.Declarations[0]; d.Reason != inventory.ReasonNPMOptionalPrecedence || d.Version != "0.1.0" {
		t.Fatalf("shadowed declaration=%+v", d)
	}
}

func TestMissingOptionalLockRetainsOnlyDeclaration(t *testing.T) {
	root, err := processLockfileV3([]byte(`{"lockfileVersion":3,"packages":{"":{"optionalDependencies":{"absent":"^1"}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(root.Dependencies) != 0 || len(root.UnpropagatedDeclarations) != 1 {
		t.Fatalf("root=%+v", root)
	}
	d := root.UnpropagatedDeclarations[0]
	if d.Reason != inventory.ReasonNPMOptionalNotLocked || d.Version != "^1" || !*d.Optional {
		t.Fatalf("declaration=%+v", d)
	}
}
