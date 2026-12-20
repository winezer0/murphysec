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

func TestMavenReactorSelectsOnlyActiveProfileModules(t *testing.T) {
	for _, tc := range []struct {
		name, settings string
		args           []string
		want           []string
	}{
		{"default", `<settings/>`, nil, []string{"default", "regular", "root", "shared"}},
		{"explicit", `<settings/>`, []string{"-Pselected"}, []string{"regular", "root", "selected", "shared"}},
		{"settings", `<settings><activeProfiles><activeProfile>selected</activeProfile></activeProfiles></settings>`, nil, []string{"regular", "root", "selected", "shared"}},
		{"disabled settings", `<settings><activeProfiles><activeProfile>selected</activeProfile></activeProfiles></settings>`, []string{"-P!selected"}, []string{"default", "regular", "root", "shared"}},
		{"disabled default", `<settings/>`, []string{"-P!default"}, []string{"regular", "root", "shared"}},
		{"property", `<settings/>`, []string{"-Dfeature=enabled"}, []string{"property", "regular", "root", "shared"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, _ := settingsProfileResolver(t, tc.settings, tc.args)
			root := t.TempDir()
			body := `<modules><module>regular</module><module>shared</module></modules><profiles><profile><id>default</id><activation><activeByDefault>true</activeByDefault></activation><modules><module>default</module><module>./shared</module></modules></profile><profile><id>selected</id><modules><module>selected</module><module>shared/../shared</module></modules></profile><profile><id>property</id><activation><property><name>feature</name><value>enabled</value></property></activation><modules><module>property</module></modules></profile><profile><id>inactive</id><modules><module>missing</module><module>broken</module></modules></profile></profiles>`
			writeProfilePom(t, filepath.Join(root, "pom.xml"), `<project>`+fixturePom("root", "1", body)+`</project>`)
			for _, module := range []string{"regular", "shared", "default", "selected", "property"} {
				writeProfilePom(t, filepath.Join(root, module, "pom.xml"), `<project>`+fixturePom(module, "1", "")+`</project>`)
			}
			writeProfilePom(t, filepath.Join(root, "broken", "pom.xml"), `<project><broken>`)
			poms, err := ReadLocalProject(ctx, root)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, pom := range poms {
				got = append(got, pom.Project.ArtifactID)
			}
			sort.Strings(got)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("reactor=%v want=%v", got, tc.want)
			}
			if warnings := scanerr.GetAll(ctx); len(warnings) != 0 {
				t.Fatalf("inactive modules produced warnings: %+v", warnings)
			}
		})
	}
}

func TestMavenReactorActivationIsLocalToEachPOM(t *testing.T) {
	ctx, _ := settingsProfileResolver(t, `<settings/>`, []string{"-Dfeature=enabled"})
	root := t.TempDir()
	body := `<profiles><profile><id>conditional</id><activation><property><name>feature</name><value>enabled</value></property></activation><modules><module>child</module></modules></profile></profiles>`
	writeProfilePom(t, filepath.Join(root, "pom.xml"), `<project>`+fixturePom("root", "1", body)+`</project>`)
	child := `<modules><module>../shared/pom.xml</module></modules><profiles><profile><id>conditional</id><modules><module>missing</module></modules></profile></profiles>`
	writeProfilePom(t, filepath.Join(root, "child", "pom.xml"), `<project>`+fixturePom("child", "1", child)+`</project>`)
	writeProfilePom(t, filepath.Join(root, "shared", "pom.xml"), `<project>`+fixturePom("shared", "1", `<modules><module>..</module></modules>`)+`</project>`)
	poms, err := ReadLocalProject(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, pom := range poms {
		got = append(got, pom.Project.ArtifactID)
	}
	if want := []string{"root", "child", "shared"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("nested reactor=%v want=%v", got, want)
	}
	if warnings := scanerr.GetAll(ctx); len(warnings) != 0 {
		t.Fatalf("inactive child profile produced warnings: %+v", warnings)
	}
}

func TestMavenReactorUnknownActivationRetainsCoverageDiagnostic(t *testing.T) {
	ctx, _ := settingsProfileResolver(t, `<settings/>`, nil)
	root := t.TempDir()
	writeProfilePom(t, filepath.Join(root, "pom.xml"), `<project>`+fixturePom("root", "1", `<profiles><profile><id>unknown</id><activation><os><version>unavailable</version></os></activation><modules><module>missing</module></modules></profile></profiles>`)+`</project>`)
	writeProfilePom(t, filepath.Join(root, "missing", "pom.xml"), `<project>`+fixturePom("conservatively-enabled", "1", "")+`</project>`)
	poms, err := ReadLocalProject(ctx, root)
	if err != nil || len(poms) != 2 || poms[1].Project.ArtifactID != "conservatively-enabled" {
		t.Fatalf("known root lost: poms=%v err=%v", poms, err)
	}
	warnings := scanerr.GetAll(ctx)
	if len(warnings) != 1 || warnings[0].Kind != scanerr.KindMavenProfileActivationUnknown {
		t.Fatalf("unknown module activation diagnostics=%+v", warnings)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := ReadLocalProject(canceled, root); err != context.Canceled {
		t.Fatalf("cancellation=%v", err)
	}
}

func TestMavenUnknownActivationIncludesDependencyFactsUnlessDisabled(t *testing.T) {
	t.Setenv("JAVA_VERSION", "")
	for _, activation := range []string{`<os><version>unavailable</version></os>`, `<jdk>[17,)</jdk>`, `<file><exists>${basedir}/${unresolved.path}/flag</exists></file>`} {
		for _, disabled := range []bool{false, true} {
			t.Run(activation+map[bool]string{false: "/enabled", true: "/disabled"}[disabled], func(t *testing.T) {
				var args []string
				if disabled {
					args = []string{"-P!unknown"}
				}
				ctx, resolver := settingsProfileResolver(t, `<settings/>`, args)
				config := toolver.Get(ctx)
				config.Maven.JavaHome = filepath.Join(t.TempDir(), "missing-jdk")
				ctx = toolver.WithConfig(ctx, config)
				body := `<profiles><profile><id>unknown</id><activation>` + activation + `</activation><dependencies>` + fixtureDependency("conservative", "1", "") + `</dependencies></profile></profiles>`
				addRepositoryFixture(t, resolver, "root", body)
				pom, err := resolver.ResolvePom(ctx, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
				if err != nil {
					t.Fatal(err)
				}
				deps := pom.ListDependencies()
				warnings := scanerr.GetAll(ctx)
				if disabled {
					if len(deps) != 0 || len(warnings) != 0 {
						t.Fatalf("disabled profile leaked: deps=%v warnings=%v", deps, warnings)
					}
					return
				}
				if len(deps) != 1 || deps[0].ArtifactID != "conservative" || len(warnings) != 1 || warnings[0].Kind != scanerr.KindMavenProfileActivationUnknown {
					t.Fatalf("unknown profile omitted or not diagnosed: deps=%v warnings=%v", deps, warnings)
				}
			})
		}
	}
}
