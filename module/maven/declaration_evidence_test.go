package maven

import (
	"testing"
)

func TestMavenDeclarationSurvivesMediationAndManagement(t *testing.T) {
	for _, tc := range []struct {
		name, root, want string
		index            int
	}{
		{"nearest", `<dependencies>` + fixtureDependency("left", "1", "") + fixtureDependency("target", "3", "") + `</dependencies>`, "2", 0},
		{"management", `<dependencyManagement><dependencies>` + fixtureDependency("target", "3", "") + `</dependencies></dependencyManagement><dependencies>` + fixtureDependency("left", "1", "") + `</dependencies>`, "2", 0},
		{"managed versionless", `<dependencyManagement><dependencies>` + fixtureDependency("target", "3", "") + `</dependencies></dependencyManagement><dependencies>` + fixtureDependency("target", "", "") + `</dependencies>`, "", -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := mediationTree(t, tc.root, fixturePom("left", "1", `<dependencies>`+fixtureDependency("target", "2", "")+`</dependencies>`), fixturePom("target", "2", ""), fixturePom("target", "3", ""))
			dep := tree.Children[0]
			if tc.index >= 0 {
				dep = dep.Children[0]
			}
			converted := _convDep(dep)
			if converted.DeclaredVersion != tc.want || converted.CompVersion != "3" || converted.Declaration == nil || converted.Declaration.Version != tc.want {
				t.Fatalf("raw declaration lost: %+v", converted)
			}
			if len(converted.Decisions) != 1 || converted.Decisions[0].Original != tc.want || converted.Decisions[0].Effective != "3" {
				t.Fatalf("decision lost: %+v", converted.Decisions)
			}
			if len(converted.Declaration.Evidence) == 0 || converted.Declaration.Evidence[0].Location.Path == "" {
				t.Fatal("owning POM missing")
			}
		})
	}
}
