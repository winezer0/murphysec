package maven

import (
	"context"
	"reflect"
	"testing"

	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/scago/inventory"
)

func TestTargetEnvironmentRemainsExplicitAndFrozen(t *testing.T) {
	t.Setenv("JAVA_VERSION", "99")
	environment := inventory.MavenEnvironment{Profiles: []string{"production", "!test"}, Properties: map[string]string{"env.TARGET": "release"}}
	ctx := WithTargetEnvironment(context.Background(), environment)
	environment.Profiles[0] = "changed"
	environment.Properties["env.TARGET"] = "changed"
	if got := configuredJavaVersion(ctx); got != "" {
		t.Fatalf("host JDK leaked into target: %q", got)
	}
	explicit, disabled, _ := parseMavenProfileArgs(mavenProfileArgs(ctx))
	if !explicit["production"] || !disabled["test"] {
		t.Fatal("target profile selection changed")
	}
	if got := mavenProfileProperties(ctx, nil)["env.TARGET"]; got != "release" {
		t.Fatalf("target properties changed: %q", got)
	}
}

func TestTargetProfileDiagnosticKeepsModelOwner(t *testing.T) {
	for _, tc := range []struct {
		name, path, want string
	}{
		{name: "source file", path: "module/pom.xml", want: "module/pom.xml"},
		{name: "repository model", want: "org.example:child:1.2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := scanerr.WithCtx(WithTargetEnvironment(context.Background(), inventory.MavenEnvironment{}))
			project := &gopom.Project{ArtifactID: "child", Parent: gopom.Parent{GroupID: "org.example", Version: "1.2"}, Profiles: []gopom.Profile{{ID: "target", Activation: gopom.Activation{JDK: "25"}}}}
			selectTargetMavenProfiles(ctx, project, tc.path, inventory.MavenEnvironment{})
			diagnostics := scanerr.GetAll(ctx)
			if len(diagnostics) != 1 || diagnostics[0].POM != tc.want || diagnostics[0].Profile != "target" {
				t.Fatalf("lost model owner: %+v", diagnostics)
			}
		})
	}
}

func TestTargetActivationUnknowns(t *testing.T) {
	for _, tc := range []struct {
		name        string
		activation  gopom.Activation
		environment inventory.MavenEnvironment
		want        []string
	}{
		{name: "unknown jdk", activation: gopom.Activation{JDK: "25"}, want: []string{"jdk"}},
		{name: "explicit jdk", activation: gopom.Activation{JDK: "25"}, environment: inventory.MavenEnvironment{JDK: "25"}},
		{name: "unresolved range", activation: gopom.Activation{JDK: "[17"}, environment: inventory.MavenEnvironment{JDK: "17"}, want: []string{"jdk"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := targetActivationUnknowns(tc.activation, tc.environment); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("unknown conditions = %v, want %v", got, tc.want)
			}
		})
	}
}
