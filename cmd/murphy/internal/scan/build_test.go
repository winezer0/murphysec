package scan

import (
	"github.com/winezer0/murphysec/v3/model"
	"testing"
)

func TestBuildCLIContract(t *testing.T) {
	for _, value := range []string{"off", "auto", "on"} {
		t.Run(value, func(t *testing.T) {
			cmd := SbomScan()
			if cmd.Flags().Lookup("no-build") != nil {
				t.Fatal("obsolete flag retained")
			}
			if err := cmd.ParseFlags([]string{"--build=" + value}); err != nil {
				t.Fatal(err)
			}
			if got := cmd.Flags().Lookup("build").Value.String(); got != value {
				t.Fatalf("build=%s", got)
			}
		})
	}
	cmd := SbomScan()
	if got := cmd.Flags().Lookup("build").Value.String(); got != string(model.BuildAuto) {
		t.Fatalf("default=%s", got)
	}
	if err := cmd.ParseFlags([]string{"--build=invalid"}); err == nil {
		t.Fatal("invalid mode accepted")
	}
}

func TestCommandOptionsAreIndependent(t *testing.T) {
	first, second, environment := SbomScan(), SbomScan(), EnvCmd()
	if err := first.ParseFlags([]string{"--build=off", "--out=changed.json", "--format=msdx1.1+json", "--exclude-dev", "--maven-settings=private.xml", "--maven-version=4"}); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"build": "auto", "out": "spdx.json", "format": "spdx-json", "exclude-dev": "false", "maven-settings": "", "maven-version": ""} {
		if got := second.Flags().Lookup(name).Value.String(); got != want {
			t.Fatalf("%s=%s want %s", name, got, want)
		}
	}
	if got := environment.Flags().Lookup("format").Value.String(); got != "spdx-json" {
		t.Fatal(got)
	}
	if environment.Flags().Lookup("build") != nil {
		t.Fatal("environment scan exposes source build policy")
	}
	for _, name := range []string{"sbom-format", "sbom-output"} {
		if first.Flags().Lookup(name) != nil {
			t.Fatalf("obsolete flag %s", name)
		}
	}
}
