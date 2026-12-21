package npm

import "testing"

func TestLockDeclarationsRetainOptionalAndDevelopmentSeparately(t *testing.T) {
	root, err := processLockfileV3([]byte(`{"name":"app","version":"1","lockfileVersion":3,"packages":{"":{"optionalDependencies":{"opt":"^1"},"devDependencies":{"tool":"~2"}},"node_modules/opt":{"version":"1.2.0"},"node_modules/tool":{"version":"2.1.0","dev":true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(root.Dependencies) != 2 {
		t.Fatalf("dependencies=%+v", root.Dependencies)
	}
	for _, dep := range root.Dependencies {
		if dep.Declaration == nil || dep.Declaration.Optional == nil {
			t.Fatalf("missing declaration: %+v", dep)
		}
		if dep.CompName == "opt" && (!*dep.Declaration.Optional || dep.DevOnly || dep.Declaration.Version != "^1") {
			t.Fatalf("optional conflated with development: %+v", dep)
		}
		if dep.CompName == "tool" && (*dep.Declaration.Optional || !dep.DevOnly || dep.Declaration.Version != "~2") {
			t.Fatalf("development declaration lost: %+v", dep)
		}
	}
}
