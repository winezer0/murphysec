package maven

import "testing"

func TestMavenMediationUsesSelectedVersionDescendants(t *testing.T) {
	for _, tc := range []struct {
		name, roots, rightDependency, want string
	}{
		{"shallower later branch", fixtureDependency("left", "1", "") + fixtureDependency("right", "1", ""), fixtureDependency("target", "3", ""), "3"},
		{"shallower earlier branch", fixtureDependency("right", "1", "") + fixtureDependency("left", "1", ""), fixtureDependency("target", "3", ""), "3"},
		{"direct declaration last", fixtureDependency("left", "1", "") + fixtureDependency("right", "1", "") + fixtureDependency("target", "4", ""), fixtureDependency("target", "3", ""), "4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := mediationTree(t, `<dependencies>`+tc.roots+`</dependencies>`,
				fixturePom("left", "1", `<dependencies>`+fixtureDependency("middle", "1", "")+`</dependencies>`),
				fixturePom("middle", "1", `<dependencies>`+fixtureDependency("target", "2", "")+`</dependencies>`),
				fixturePom("right", "1", `<dependencies>`+tc.rightDependency+`</dependencies>`),
				fixturePom("target", "2", `<dependencies>`+fixtureDependency("old-leaf", "1", "")+`</dependencies>`),
				fixturePom("target", "3", `<dependencies>`+fixtureDependency("chosen-leaf", "1", "")+`</dependencies>`),
				fixturePom("target", "4", `<dependencies>`+fixtureDependency("direct-leaf", "1", "")+`</dependencies>`),
				fixturePom("old-leaf", "1", ""), fixturePom("chosen-leaf", "1", ""), fixturePom("direct-leaf", "1", ""))
			found := map[string]int{}
			var visit func(Dependency)
			visit = func(dep Dependency) {
				found[dep.ArtifactId]++
				if dep.ArtifactId == "target" && dep.Version != tc.want {
					t.Errorf("target version = %q, want %q", dep.Version, tc.want)
				}
				for _, child := range dep.Children {
					visit(child)
				}
			}
			visit(*tree)
			leaf := "chosen-leaf"
			if tc.want == "4" {
				leaf = "direct-leaf"
			}
			if found[leaf] != 1 || found["old-leaf"] != 0 || found["target"] < 2 {
				t.Fatalf("selected POM descendants = %v", found)
			}
		})
	}
}

// TestMavenRangeDeclarationsRetainEvidence distinguishes selected POMs from the
// interval declarations and verifies rebuilding the selected descendants.
func TestMavenRangeDeclarationsRetainEvidence(t *testing.T) {
	for _, declaration := range []string{"[2]", "[1,3)", "(,2]", "[2,)", "(,1],[3,)"} {
		t.Run(declaration, func(t *testing.T) {
			tree := mediationTree(t, `<dependencies>`+fixtureDependency("target", declaration, `<classifier>linux-x86_64</classifier>`)+`</dependencies>`,
				fixturePom("target", "1", `<dependencies>`+fixtureDependency("lower-leaf", "1", "")+`</dependencies>`),
				fixturePom("target", "2", `<dependencies>`+fixtureDependency("upper-leaf", "1", "")+`</dependencies>`),
				fixturePom("lower-leaf", "1", ""), fixturePom("upper-leaf", "1", ""))
			deps := convDeps(tree.Children)
			preserveDeclarations(deps)
			if len(deps) != 1 {
				t.Fatalf("known range dependency lost: %+v", deps)
			}
			dep := deps[0]
			wantVersion, wantLeaf := "2", "fixture:upper-leaf"
			if declaration == "(,1],[3,)" {
				wantVersion, wantLeaf = "1", "fixture:lower-leaf"
			}
			if dep.CompVersion != wantVersion || dep.DeclaredVersion != declaration || dep.MavenClassifier != "linux-x86_64" || len(dep.Dependencies) != 1 || dep.Dependencies[0].CompName != wantLeaf {
				t.Fatalf("selected POM or declaration incorrect: %+v", dep)
			}
		})
	}
}
