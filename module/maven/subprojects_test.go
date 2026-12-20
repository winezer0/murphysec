package maven

import (
	"context"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/toolver"
)

func TestMaven4SubprojectDiscovery(t *testing.T) {
	profile := `<profiles><profile><id>selected</id><subprojects><subproject>b</subproject></subprojects></profile></profiles>`
	for _, test := range []struct {
		name, version, model, packaging, body string
		args                                  []string
		want                                  []string
	}{
		{"explicit", "4", "4.1.0", "pom", `<subprojects><subproject>a</subproject></subprojects>`, nil, []string{"a", "root"}},
		{"automatic", "4", "4.1.0", "pom", "", nil, []string{"a", "b", "root"}},
		{"empty allows automatic", "4", "4.1.0", "pom", `<subprojects/>`, nil, []string{"a", "b", "root"}},
		{"automatic precedes profile", "4", "4.1.0", "pom", profile, []string{"-Pselected"}, []string{"a", "b", "root"}},
		{"inactive profile", "4", "4.1.0", "pom", `<subprojects><subproject>a</subproject></subprojects>` + profile, nil, []string{"a", "root"}},
		{"active profile", "4", "4.1.0", "pom", `<subprojects><subproject>a</subproject></subprojects>` + profile, []string{"-Pselected"}, []string{"a", "b", "root"}},
		{"disabled profile", "4", "4.1.0", "pom", `<subprojects><subproject>a</subproject></subprojects>` + profile, []string{"-P!selected"}, []string{"a", "root"}},
		{"default profile", "4", "4.1.0", "pom", `<subprojects><subproject>a</subproject></subprojects><profiles><profile><id>default</id><activation><activeByDefault>true</activeByDefault></activation><subprojects><subproject>b</subproject></subprojects></profile></profiles>`, nil, []string{"a", "b", "root"}},
		{"unknown profile remains conservative", "4", "4.1.0", "pom", `<subprojects><subproject>a</subproject></subprojects><profiles><profile><id>unknown</id><activation><os><version>unavailable</version></os></activation><subprojects><subproject>b</subproject></subprojects></profile></profiles>`, nil, []string{"a", "b", "root"}},
		{"legacy model", "4", "4.0.0", "pom", "", nil, []string{"root"}},
		{"unknown engine", "", "4.1.0", "pom", "", nil, []string{"root"}},
		{"maven3", "3", "4.1.0", "pom", "", nil, []string{"root"}},
		{"non aggregator", "4", "4.1.0", "jar", "", nil, []string{"root"}},
		{"duplicate paths", "4", "4.1.0", "pom", `<modules><module>a</module></modules><subprojects><subproject>./a</subproject><subproject>a/..</subproject></subprojects>`, nil, []string{"a", "root"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeProfilePom(t, filepath.Join(root, "pom.xml"), `<project><modelVersion>`+test.model+`</modelVersion>`+fixturePom("root", "1", `<packaging>`+test.packaging+`</packaging>`+test.body)+`</project>`)
			for _, child := range []string{"a", "b"} {
				writeProfilePom(t, filepath.Join(root, child, "pom.xml"), `<project>`+fixturePom(child, "1", "")+`</project>`)
			}
			// A nested POM without a direct parent POM is not an automatic child.
			writeProfilePom(t, filepath.Join(root, "container", "nested", "pom.xml"), `<project>`+fixturePom("hidden", "1", "")+`</project>`)
			settings := filepath.Join(root, "user.xml")
			writeProfilePom(t, settings, `<settings/>`)
			ctx := toolver.WithConfig(scanerr.WithCtx(context.Background()), &toolver.Config{Maven: toolver.Maven{MavenVersion: test.version, MavenSettingPath: settings, AdditionalArgs: test.args}})
			poms, err := ReadLocalProject(ctx, root)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, pom := range poms {
				got = append(got, pom.Project.ArtifactID)
			}
			sort.Strings(got)
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("projects=%v want=%v", got, test.want)
			}
			if test.name == "unknown engine" {
				found := false
				for _, warning := range scanerr.GetAll(ctx) {
					found = found || warning.Kind == scanerr.KindMavenSemanticsUnknown
				}
				if !found {
					t.Fatal("missing automatic-discovery version evidence diagnostic")
				}
			}
		})
	}
}

func TestMaven4NestedAutomaticSubprojects(t *testing.T) {
	root := t.TempDir()
	for name, directory := range map[string]string{"root": root, "child": filepath.Join(root, "child"), "nested": filepath.Join(root, "child", "nested")} {
		writeProfilePom(t, filepath.Join(directory, "pom.xml"), `<project><modelVersion>4.1.0</modelVersion>`+fixturePom(name, "1", `<packaging>pom</packaging>`)+`</project>`)
	}
	ctx := context.WithValue(scanerr.WithCtx(context.Background()), mavenSemanticsKey{}, mavenSemantics4)
	poms, err := readLocalProject(ctx, root)
	if err != nil || len(poms) != 3 || poms[2].Project.ArtifactID != "nested" {
		t.Fatalf("nested discovery: poms=%+v err=%v", poms, err)
	}
}

func TestMaven4SubprojectReadFailuresRetainOtherModules(t *testing.T) {
	root := t.TempDir()
	writeProfilePom(t, filepath.Join(root, "pom.xml"), `<project><modelVersion>4.1.0</modelVersion>`+fixturePom("root", "1", `<packaging>pom</packaging>`)+`</project>`)
	writeProfilePom(t, filepath.Join(root, "good", "pom.xml"), `<project>`+fixturePom("good", "1", "")+`</project>`)
	writeProfilePom(t, filepath.Join(root, "broken", "pom.xml"), `<project><broken>`)
	ctx := context.WithValue(scanerr.WithCtx(context.Background()), mavenSemanticsKey{}, mavenSemantics4)
	poms, err := readLocalProject(ctx, root)
	if err != nil || len(poms) != 2 || len(scanerr.GetAll(ctx)) < 2 {
		t.Fatalf("partial discovery lost: poms=%+v err=%v warnings=%+v", poms, err, scanerr.GetAll(ctx))
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := readLocalProject(cancelled, root); err != context.Canceled {
		t.Fatalf("cancellation=%v", err)
	}
	if modules := discoverMavenSubprojects(ctx, filepath.Join(root, "absent")); len(modules) != 0 {
		t.Fatalf("nonexistent directory=%v", modules)
	}
}
