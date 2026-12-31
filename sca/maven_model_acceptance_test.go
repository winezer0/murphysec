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
	"github.com/winezer0/murphysec/v4/model"
	"github.com/winezer0/murphysec/v4/sca"
	"github.com/winezer0/murphysec/v4/scanerr"
	"github.com/winezer0/murphysec/v4/toolver"
	"github.com/winezer0/scago/inventory"
)

func TestSDKMavenModelSettingsContract(t *testing.T) {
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
			published, publishErr := result.InventoryResult()
			if publishErr != nil {
				t.Fatal(publishErr)
			}
			encodedResult, publishErr := json.Marshal(published)
			if publishErr != nil {
				t.Fatal(publishErr)
			}
			var read inventory.Result
			if publishErr := json.Unmarshal(encodedResult, &read); publishErr != nil || len(read.Document.Components) < len(got) {
				t.Fatalf("native Maven evidence lost during shared publication: %+v %v", read, publishErr)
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
			want := c.Want
			if c.NativeWant != nil {
				want = c.NativeWant
			}
			if want != nil && !reflect.DeepEqual(got, want) {
				t.Errorf("components = %v; want %v", got, want)
			}
			hasModelDiagnostic := scanErr != nil
			hasExpectedDiagnostic := c.WantDiagnostic == ""
			for _, warning := range result.Warnings {
				hasModelDiagnostic = hasModelDiagnostic || warning.Kind != scanerr.KindBuildDisabled
				hasExpectedDiagnostic = hasExpectedDiagnostic || warning.Kind == c.WantDiagnostic
			}
			if !hasExpectedDiagnostic {
				t.Errorf("expected diagnostic %q missing: %+v", c.WantDiagnostic, result.Warnings)
			}
			if c.MavenModelError && !hasModelDiagnostic {
				t.Error("invalid model/settings lacks a specific coverage or failure diagnostic")
			}
		})
	}
}

func TestSDKMavenInvalidInheritedRootPreservesFacts(t *testing.T) {
	base := t.TempDir()
	c := prepareModelProbe(t, base, "invalid-inherited-root")
	body := `<parent><groupId>fixture</groupId><artifactId>parent</artifactId><version>[1,3)</version><relativePath/></parent><dependencies>` + modelProbeDependency("target", "") + `</dependencies>`
	modelProbeWrite(t, filepath.Join(c.Project, "pom.xml"), modelProbeProject("root", "", body))
	config := &toolver.Config{Maven: toolver.Maven{MavenSettingPath: c.UserSettings, MavenCommand: c.MavenCommand}}
	result, err := sca.Scan(toolver.WithConfig(context.Background(), config), sca.Options{Path: c.Project, Build: model.BuildOff, SkipSkillScan: true})
	if err != nil || result == nil || len(result.Modules) != 1 {
		t.Fatalf("partial source model unavailable: result=%+v err=%v", result, err)
	}
	module := result.Modules[0]
	if module.ModuleVersion != "" || len(module.Dependencies) != 1 || module.Dependencies[0].CompVersion != "2" || len(module.Dependencies[0].Dependencies) != 1 {
		t.Fatalf("invented root version or lost dependency facts: %+v", module)
	}
	for _, warning := range result.Warnings {
		if warning.Kind == scanerr.KindMavenModelUnsupported {
			return
		}
	}
	t.Fatalf("missing invalid-model diagnostic: %+v", result.Warnings)
}

func TestSDKMavenExplicitSemanticsOverridesWrapper(t *testing.T) {
	base := t.TempDir()
	c := prepareModelProbe(t, base, "explicit-semantics")
	modelProbeWrite(t, filepath.Join(c.Project, ".mvn", "settings.xml"), `<settings>`+modelProbeProfile("2")+`</settings>`)
	modelProbeWrite(t, filepath.Join(c.Project, "pom.xml"), modelProbeProject("root", "1", `<properties><selected.version>1</selected.version></properties><dependencies>`+modelProbeDependency("target", "${selected.version}")+`</dependencies>`))
	for _, test := range []struct {
		version, want string
		warning       bool
	}{{"3", "1", true}, {"4", "2", false}, {"invalid", "1", true}, {"", "2", false}} {
		t.Run("explicit="+test.version, func(t *testing.T) {
			config := &toolver.Config{Maven: toolver.Maven{MavenVersion: test.version, MavenCommand: c.MavenCommand, MavenSettingPath: c.UserSettings, AdditionalArgs: []string{"-gs", c.GlobalSettings}}}
			result, err := sca.Scan(toolver.WithConfig(context.Background(), config), sca.Options{Path: c.Project, Build: model.BuildOff, SkipSkillScan: true})
			if result == nil || err != nil || len(result.Modules) != 1 || len(result.Modules[0].Dependencies) != 1 || result.Modules[0].Dependencies[0].CompVersion != test.want {
				t.Fatalf("explicit semantics did not reach dependency graph: result=%+v error=%v", result, err)
			}
			hasDiagnostic := false
			for _, warning := range result.Warnings {
				hasDiagnostic = hasDiagnostic || warning.Kind == scanerr.KindMavenSemanticsUnknown
			}
			if hasDiagnostic != test.warning {
				t.Fatalf("version evidence diagnostic=%v want %v", hasDiagnostic, test.warning)
			}
		})
	}
}

func TestSDKMaven41ReportsUnsupportedModelWithoutDroppingKnownDependency(t *testing.T) {
	base := t.TempDir()
	c := prepareModelProbe(t, base, "model41")
	pom := modelProbeProject("root", "1", `<subprojects><subproject>unsupported-child</subproject></subprojects><dependencies>`+modelProbeDependency("target", "2")+`</dependencies>`)
	pom = strings.ReplaceAll(pom, "4.0.0", "4.1.0")
	modelProbeWrite(t, filepath.Join(c.Project, "pom.xml"), pom)
	config := &toolver.Config{Maven: toolver.Maven{MavenSettingPath: c.UserSettings, MavenCommand: c.MavenCommand}}
	result, err := sca.Scan(toolver.WithConfig(context.Background(), config), sca.Options{Path: c.Project, Build: model.BuildOff, SkipSkillScan: true})
	if err != nil || result == nil || len(result.Modules) != 1 || len(result.Modules[0].Dependencies) != 1 || result.Modules[0].Dependencies[0].CompVersion != "2" {
		t.Fatalf("known facts lost for partially supported model: result=%+v error=%v", result, err)
	}
	for _, warning := range result.Warnings {
		if warning.Kind == scanerr.KindMavenModelUnsupported {
			return
		}
	}
	t.Fatalf("unsupported subproject/inference coverage was silently accepted: %+v", result.Warnings)
}
