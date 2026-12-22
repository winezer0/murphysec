package maven

import (
	"context"
	"reflect"
	"testing"

	"github.com/vifraa/gopom"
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
