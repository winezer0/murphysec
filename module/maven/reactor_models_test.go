package maven

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/scanerr"
)

func TestReactorInferenceRequiresSourceEvidence(t *testing.T) {
	for _, semantics := range []mavenSemantics{mavenSemanticsUnknown, mavenSemantics3, mavenSemantics4} {
		t.Run(string(rune('0'+semantics)), func(t *testing.T) {
			root := t.TempDir()
			writeProfilePom(t, filepath.Join(root, "pom.xml"), `<project><modelVersion>4.1.0</modelVersion>`+fixturePom("app", "1", `<subprojects><subproject>lib</subproject></subprojects><dependencies>`+fixtureDependency("lib", "", "")+`</dependencies>`)+`</project>`)
			writeProfilePom(t, filepath.Join(root, "lib", "pom.xml"), `<project>`+fixturePom("lib", "2", "")+`</project>`)
			ctx := context.WithValue(scanerr.WithCtx(context.Background()), mavenSemanticsKey{}, semantics)
			resolver := NewPomResolver(ctx, nil)
			poms, err := resolver.readSourceProjects(ctx, root)
			if err != nil || len(poms) != 2 {
				t.Fatalf("source models=%+v err=%v", poms, err)
			}
			want := ""
			if semantics == mavenSemantics4 {
				want = "2"
			}
			if got := poms[0].Project.Dependencies[0].Version; got != want {
				t.Fatalf("version=%q want=%q", got, want)
			}
		})
	}
}

func TestSourceDependencyOverrideRetainsCorrectVersionProvenance(t *testing.T) {
	for _, version := range []string{"", "3"} {
		t.Run("override="+version, func(t *testing.T) {
			builder := newPomBuilder()
			parent := gopom.Dependency{GroupID: "fixture", ArtifactID: "lib", Version: "2"}
			identity := identityOf(parent)
			builder.mergeSourceDependencies([]gopom.Dependency{parent}, map[dependencyIdentity]string{identity: "2"})
			child := parent
			child.Version = version
			builder.mergeSourceDependencies([]gopom.Dependency{child}, nil)
			want, source := "2", "2"
			if version != "" {
				want, source = "3", ""
			}
			deps := builder.deps.listAll()
			if len(deps) != 1 || deps[0].Version != want || builder.resolvedInferredVersions()[identity] != source {
				t.Fatalf("dependencies=%+v inferred=%+v", deps, builder.resolvedInferredVersions())
			}
		})
	}
}

func TestDuplicateModuleCoordinatesRetainIndependentPaths(t *testing.T) {
	deps := newDepsMap()
	coordinate := Coordinate{"fixture", "lib", "2"}
	deps.put(coordinate, []Dependency{{Coordinate: Coordinate{"fixture", "left", "1"}}}, "a/pom.xml")
	deps.put(coordinate, []Dependency{{Coordinate: Coordinate{"fixture", "right", "1"}}}, "b/pom.xml")
	entries := deps.ListAllEntries()
	if len(entries) != 2 || entries[0].relativePath != "a/pom.xml" || entries[1].children[0].ArtifactId != "right" {
		t.Fatalf("module facts overwritten: %+v", entries)
	}
}
