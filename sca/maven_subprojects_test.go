package sca_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/sca"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/toolver"
)

func TestSDKMaven4SubprojectsRetainModuleGraphs(t *testing.T) {
	profile := `<profiles><profile><id>selected</id><subprojects><subproject>b</subproject></subprojects></profile></profiles>`
	for _, test := range []struct {
		name, body string
		args       []string
		want       []string
	}{
		{"explicit", `<subprojects><subproject>a</subproject></subprojects>`, nil, []string{"a", "root"}},
		{"automatic", "", nil, []string{"a", "b", "root"}},
		{"empty", `<subprojects/>`, nil, []string{"a", "b", "root"}},
		{"profile", `<subprojects><subproject>a</subproject></subprojects>` + profile, []string{"-Pselected"}, []string{"a", "b", "root"}},
		{"inactive", `<subprojects><subproject>a</subproject></subprojects>` + profile, nil, []string{"a", "root"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			base := t.TempDir()
			if evidence := os.Getenv("MURPHY_MAVEN_SUBPROJECT_EVIDENCE"); evidence != "" {
				base = evidence
			}
			c := prepareModelProbe(t, base, test.name)
			body := `<packaging>pom</packaging>` + test.body + `<dependencies>` + modelProbeDependency("target", "1") + `</dependencies>`
			modelProbeWrite(t, filepath.Join(c.Project, "pom.xml"), strings.ReplaceAll(modelProbeProject("root", "1", body), "4.0.0", "4.1.0"))
			for _, child := range []string{"a", "b"} {
				modelProbeWrite(t, filepath.Join(c.Project, child, "pom.xml"), modelProbeProject(child, "1", `<dependencies>`+modelProbeDependency("target", "2")+`</dependencies>`))
			}
			c.Args = test.args
			manifest, err := json.MarshalIndent(c, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			modelProbeWrite(t, filepath.Join(base, test.name, "case.json"), string(manifest))
			config := &toolver.Config{Maven: toolver.Maven{MavenCommand: c.MavenCommand, MavenSettingPath: c.UserSettings, AdditionalArgs: test.args}}
			result, err := sca.Scan(toolver.WithConfig(context.Background(), config), sca.Options{Path: c.Project, Build: model.BuildOff, SkipSkillScan: true})
			if err != nil || result == nil {
				t.Fatalf("source scan: result=%+v err=%v", result, err)
			}
			var got []string
			for _, module := range result.Modules {
				got = append(got, strings.TrimPrefix(module.ModuleName, "fixture:"))
				wantVersion := "2"
				if module.ModuleName == "fixture:root" {
					wantVersion = "1"
				}
				if len(module.Dependencies) != 1 || module.Dependencies[0].CompVersion != wantVersion || len(module.Dependencies[0].Dependencies) != 1 {
					t.Fatalf("module graph lost: %+v", module)
				}
			}
			sort.Strings(got)
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("modules=%v want=%v", got, test.want)
			}
			hasDiagnostic := false
			for _, warning := range result.Warnings {
				hasDiagnostic = hasDiagnostic || warning.Kind == scanerr.KindMavenModelUnsupported
			}
			if !hasDiagnostic {
				t.Fatal("unsupported model inference was marked complete")
			}
			output, err := result.MarshalSPDX()
			if err != nil {
				t.Fatal(err)
			}
			modelProbeWrite(t, filepath.Join(base, test.name, "sdk.spdx.json"), string(output))
			if _, err := os.Stat(filepath.Join(base, test.name, "unexpected-build.txt")); !os.IsNotExist(err) {
				t.Fatal("build-off invoked configured Maven")
			}
		})
	}
}
