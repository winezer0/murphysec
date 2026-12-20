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
