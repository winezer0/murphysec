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

func TestMavenDecisionEvidenceRequiresActualManagementInjection(t *testing.T) {
	deps := func(s string) string { return "<dependencies>" + s + "</dependencies>" }
	managed := func(s string) string { return "<dependencyManagement>" + deps(s) + "</dependencyManagement>" }
	bomImport := managed(fixtureDependency("bom", "2", "<type>pom</type><scope>import</scope>"))
	properties := "<properties><target.version>2</target.version></properties>"
	for _, tc := range []struct {
		name, root, raw, effective, manager string
		transitive                          bool
	}{
		{"property only", properties + bomImport + deps(fixtureDependency("target", "${target.version}", "")), "${target.version}", "2", "", false},
		{"literal only", bomImport + deps(fixtureDependency("target", "2", "")), "2", "2", "", false},
		{"injected BOM", bomImport + deps(fixtureDependency("target", "", "")), "", "2", "fixture:bom:2", false},
		{"root override", managed(fixtureDependency("target", "3", "")) + deps(fixtureDependency("left", "1", "")), "${target.version}", "3", "fixture:root:1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := mediationTree(t, tc.root,
				fixturePom("bom", "2", "<packaging>pom</packaging>"+managed(fixtureDependency("target", "2", ""))),
				fixturePom("left", "1", properties+bomImport+deps(fixtureDependency("target", "${target.version}", ""))),
				fixturePom("target", "2", ""), fixturePom("target", "3", ""))
			dep := tree.Children[0]
			if tc.transitive {
				dep = dep.Children[0]
			}
			if dep.Version != tc.effective || dep.DeclaredVersion != tc.raw {
				t.Fatalf("version selection changed: %+v", dep)
			}
			if tc.manager == "" {
				if len(dep.VersionEvidence) != 0 {
					t.Fatalf("unused management attributed to decision: %+v", dep.VersionEvidence)
				}
			} else if len(dep.VersionEvidence) != 1 || dep.VersionEvidence[0].Location.Path != tc.manager {
				t.Fatalf("actual management source missing: %+v", dep.VersionEvidence)
			}
		})
	}
}
