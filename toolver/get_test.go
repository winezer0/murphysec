package toolver

import (
	"context"
	"testing"
)

func TestInvocationConfigurationIsolation(t *testing.T) {
	original := Get(context.Background())
	config := &Config{Maven: Maven{MavenSettingPath: "private.xml", AdditionalArgs: []string{"-Pprod"}}}
	ctx := WithConfig(context.Background(), config)
	config.Maven.MavenSettingPath = "changed.xml"
	config.Maven.AdditionalArgs[0] = "changed"
	first := Get(ctx)
	if first.Maven.MavenSettingPath != "private.xml" || first.Maven.AdditionalArgs[0] != "-Pprod" {
		t.Fatalf("snapshot mutated: %+v", first)
	}
	first.Maven.AdditionalArgs[0] = "mutated"
	second := Get(WithMavenCommandOverride(ctx, "custom-mvn"))
	if second.Maven.AdditionalArgs[0] != "-Pprod" || second.Maven.MavenCommand != "custom-mvn" {
		t.Fatalf("override or isolation failed: %+v", second)
	}
	if got := Get(context.Background()); got.Maven.MavenSettingPath != original.Maven.MavenSettingPath {
		t.Fatal("invocation changed default settings")
	}
}

func TestSemanticVersionDoesNotInventInstallation(t *testing.T) {
	for _, version := range []string{"3", "4", "4.0.0-rc-7"} {
		ctx := WithConfig(context.Background(), &Config{Maven: Maven{MavenVersion: version}})
		got := Get(ctx)
		if got.Maven.MavenVersion != version || got.Maven.MavenCommand != "" {
			t.Fatalf("explicit semantic version invented an executable: %+v", got.Maven)
		}
	}
}
