package sca_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/mitchellh/go-homedir"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/sca"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/toolver"
)

func TestSDKMavenModelSettingsContract(t *testing.T) {
	includeKnownGaps := os.Getenv("MURPHY_MAVEN_MODEL_ACCEPTANCE") == "1"
	base := os.Getenv("MURPHY_MAVEN_MODEL_EVIDENCE")
	if base == "" {
		base = t.TempDir()
	}
	home := filepath.Join(base, "isolated-home")
	if err := os.MkdirAll(home, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("MAVEN_HOME", "")
	t.Setenv("M2_HOME", "")
	t.Setenv("SCA_VERSION_DIRECTORY_OFFLINE", "true")
	homedir.Reset()
	t.Cleanup(homedir.Reset)
	cases := append(modelRangeProbes(t, base), modelSettingsProbes(t, base)...)
	manifest, err := json.MarshalIndent(cases, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	modelProbeWrite(t, filepath.Join(base, "manifest.json"), string(manifest))
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			if !includeKnownGaps && !modelProbeControl(c.Name) {
				t.Skip("tracked model/settings gap: set MURPHY_MAVEN_MODEL_ACCEPTANCE=1 to assert the expected contract")
			}
			t.Chdir(c.Project)
			config := &toolver.Config{Maven: toolver.Maven{MavenCommand: c.MavenCommand, MavenSettingPath: c.UserSettings, AdditionalArgs: c.Args}}
			ctx := toolver.WithConfig(context.Background(), config)
			result, scanErr := sca.Scan(ctx, sca.Options{Path: c.Project, Build: model.BuildOff, SkipSkillScan: true})
			got := map[string]string{}
			if result == nil {
				t.Fatalf("no partial scan result: %v", scanErr)
			}
			var visit func([]model.DependencyItem)
			visit = func(dependencies []model.DependencyItem) {
				for _, dependency := range dependencies {
					name := strings.TrimPrefix(dependency.CompName, "fixture:")
					got[name] = dependency.CompVersion
					visit(dependency.Dependencies)
				}
			}
			for _, module := range result.Modules {
				visit(module.Dependencies)
			}
			data, err := result.MarshalSPDX()
			if err != nil {
				t.Fatal(err)
			}
			modelProbeWrite(t, filepath.Join(base, c.Name, "sdk.spdx.json"), string(data))
			var errorText string
			if scanErr != nil {
				errorText = scanErr.Error()
			}
			observation := struct {
				Components map[string]string `json:"components"`
				Warnings   []scanerr.Param   `json:"warnings"`
				Error      string            `json:"error"`
			}{got, result.Warnings, errorText}
			encoded, err := json.MarshalIndent(observation, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			modelProbeWrite(t, filepath.Join(base, c.Name, "sdk-observation.json"), string(encoded))
			if _, err := os.Stat(filepath.Join(base, c.Name, "unexpected-build.txt")); !os.IsNotExist(err) {
				t.Fatal("build-off scan executed the configured Maven command")
			}
			if c.Want != nil && !reflect.DeepEqual(got, c.Want) {
				t.Errorf("components = %v; want %v", got, c.Want)
			}
			hasModelDiagnostic := scanErr != nil
			for _, warning := range result.Warnings {
				hasModelDiagnostic = hasModelDiagnostic || warning.Kind != scanerr.KindBuildDisabled
			}
			if c.MavenModelError && !hasModelDiagnostic {
				t.Error("invalid model/settings lacks a specific coverage or failure diagnostic")
			}
		})
	}
}

func modelProbeControl(name string) bool {
	switch name {
	case "parent-fixed", "bom-fixed", "global-default", "user-over-project":
		return true
	default:
		return false
	}
}
