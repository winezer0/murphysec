package maven

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/toolver"
)

const settingsProfileFixture = `<settings><activeProfiles><activeProfile>selected</activeProfile><activeProfile>environment</activeProfile></activeProfiles><profiles><profile><id>environment</id><properties><selected.version>2</selected.version><feature>enabled</feature></properties></profile></profiles></settings>`

func settingsProfileResolver(t *testing.T, settings string, args []string) (context.Context, *PomResolver) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "settings.xml")
	if err := os.WriteFile(path, []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := toolver.WithConfig(scanerr.WithCtx(context.Background()), &toolver.Config{Maven: toolver.Maven{MavenSettingPath: path, AdditionalArgs: args}})
	resolver, err := prepareResolver(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	// Fixture POMs are seeded below; missing fixture data must never use HTTP.
	resolver.fetcher.remotes = nil
	resolver.fetcher.settings.Remotes = nil
	return ctx, resolver
}

func TestMavenSettingsActivatesPOMProfilesAndProperties(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want map[string]string
	}{
		{"settings activates", nil, map[string]string{"selected": "2", "property": "1"}},
		{"CLI disables settings ID", []string{"-P!selected"}, map[string]string{"property": "1"}},
		{"CLI properties override settings", []string{"-Dselected.version=3", "-Dfeature=disabled"}, map[string]string{"selected": "3"}},
		{"CLI disables settings property source", []string{"-P-environment"}, map[string]string{"selected": "1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, resolver := settingsProfileResolver(t, settingsProfileFixture, tc.args)
			body := `<properties><selected.version>1</selected.version></properties><profiles><profile><id>default</id><activation><activeByDefault>true</activeByDefault></activation><dependencies>` + fixtureDependency("default", "1", "") + `</dependencies></profile><profile><id>selected</id><activation><os><version>unavailable</version></os></activation><dependencies>` + fixtureDependency("selected", "${selected.version}", "") + `</dependencies></profile><profile><id>property</id><activation><property><name>feature</name><value>enabled</value></property></activation><dependencies>` + fixtureDependency("property", "1", "") + `</dependencies></profile></profiles>`
			addRepositoryFixture(t, resolver, "root", body)
			pom, err := resolver.ResolvePom(ctx, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]string{}
			for _, dep := range pom.ListDependencies() {
				got[dep.ArtifactID] = dep.Version
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("dependencies=%v want=%v", got, tc.want)
			}
			if warnings := scanerr.GetAll(ctx); len(warnings) != 0 {
				t.Fatalf("explicit settings selection produced activation warnings: %+v", warnings)
			}
		})
	}
}

func TestMavenSettingsProfileSelectionIsScanLocal(t *testing.T) {
	for _, settings := range []string{settingsProfileFixture, `<settings/>`, settingsProfileFixture} {
		ctx, resolver := settingsProfileResolver(t, settings, nil)
		addRepositoryFixture(t, resolver, "root", `<properties><selected.version>1</selected.version></properties><dependencies>`+fixtureDependency("library", "${selected.version}", "")+`</dependencies><profiles><profile><id>default</id><activation><activeByDefault>true</activeByDefault></activation><dependencies>`+fixtureDependency("default", "1", "")+`</dependencies></profile></profiles>`)
		pom, err := resolver.ResolvePom(ctx, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
		if err != nil {
			t.Fatal(err)
		}
		wantVersion := "1"
		if settings == settingsProfileFixture {
			wantVersion = "2"
		}
		got := map[string]string{}
		for _, dep := range pom.ListDependencies() {
			got[dep.ArtifactID] = dep.Version
		}
		// A settings ID absent from this POM does not suppress its default profile.
		if want := map[string]string{"library": wantVersion, "default": "1"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("scan-local dependencies=%v want=%v", got, want)
		}
	}
}

func TestMavenSettingsProfileFlowsThroughParentAndBOM(t *testing.T) {
	ctx, resolver := settingsProfileResolver(t, settingsProfileFixture, nil)
	addRepositoryFixture(t, resolver, "parent", `<profiles><profile><id>selected</id><properties><inherited.version>4</inherited.version></properties></profile></profiles>`)
	addRepositoryFixture(t, resolver, "bom", `<profiles><profile><id>selected</id><dependencyManagement><dependencies>`+fixtureDependency("leaf", "${selected.version}", "")+`</dependencies></dependencyManagement></profile></profiles>`)
	addRepositoryFixture(t, resolver, "root", `<parent><groupId>fixture</groupId><artifactId>parent</artifactId><version>1</version></parent><dependencyManagement><dependencies>`+fixtureDependency("bom", "1", `<type>pom</type><scope>import</scope>`)+`</dependencies></dependencyManagement><dependencies><dependency><groupId>fixture</groupId><artifactId>leaf</artifactId></dependency>`+fixtureDependency("inherited", "${inherited.version}", "")+`</dependencies>`)
	pom, err := resolver.ResolvePom(ctx, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, dep := range pom.ListDependencies() {
		got[dep.ArtifactID] = dep.Version
	}
	if want := map[string]string{"leaf": "2", "inherited": "4"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("parent/BOM dependencies=%v want=%v", got, want)
	}
}
