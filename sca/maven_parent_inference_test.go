package sca_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/sca"
	"github.com/winezer0/murphysec/v3/toolver"
)

func parentInferenceCases(t *testing.T, base string) []mavenModelCase {
	t.Helper()
	var cases []mavenModelCase
	for _, test := range []struct {
		name, parent string
		legacy, bad  bool
	}{
		{"parent-short", `<parent/>`, false, false},
		{"parent-version", `<parent><groupId>fixture</groupId><artifactId>root</artifactId></parent>`, false, false},
		{"parent-directory", `<parent><relativePath>..</relativePath></parent>`, false, false},
		{"parent-file", `<parent><relativePath>../pom.xml</relativePath></parent>`, false, false},
		{"parent-legacy", `<parent/>`, true, false},
		{"parent-chain", `<parent/>`, false, false},
		{"parent-disabled", `<parent><relativePath/></parent>`, false, true},
		{"parent-missing", `<parent><relativePath>../absent.xml</relativePath></parent>`, false, true},
		{"parent-mismatch", `<parent><groupId>other</groupId></parent>`, false, true},
		{"parent-cycle", `<parent><relativePath>../loop/pom.xml</relativePath></parent>`, false, true},
	} {
		c := prepareModelProbe(t, base, test.name)
		root := `<packaging>pom</packaging><subprojects><subproject>child</subproject></subprojects><dependencyManagement><dependencies>` + modelProbeDependency("target", "2") + `</dependencies></dependencyManagement>`
		modelProbeWrite(t, filepath.Join(c.Project, "pom.xml"), strings.ReplaceAll(modelProbeProject("root", "1", root), "4.0.0", "4.1.0"))
		childDir := filepath.Join(c.Project, "child")
		if test.name == "parent-chain" {
			modelProbeWrite(t, filepath.Join(c.Project, "pom.xml"), strings.ReplaceAll(modelProbeProject("root", "1", strings.Replace(root, "<subproject>child</subproject>", "<subproject>mid</subproject>", 1)), "4.0.0", "4.1.0"))
			modelProbeWrite(t, filepath.Join(c.Project, "mid", "pom.xml"), `<project xmlns="http://maven.apache.org/POM/4.1.0"><modelVersion>4.1.0</modelVersion><parent/><artifactId>mid</artifactId><packaging>pom</packaging><subprojects><subproject>child</subproject></subprojects></project>`)
			childDir = filepath.Join(c.Project, "mid", "child")
		}
		identity := `<artifactId>child</artifactId>`
		if test.bad {
			identity = `<groupId>fixture</groupId><artifactId>child</artifactId><version>1</version>`
		}
		body := `<project xmlns="http://maven.apache.org/POM/4.1.0"><modelVersion>4.1.0</modelVersion>` + test.parent + identity + `<dependencies>` + modelProbeDependency("target", "") + `</dependencies></project>`
		if test.legacy {
			body = strings.ReplaceAll(body, "4.1.0", "4.0.0")
		}
		modelProbeWrite(t, filepath.Join(childDir, "pom.xml"), body)
		if test.name == "parent-cycle" {
			modelProbeWrite(t, filepath.Join(c.Project, "loop", "pom.xml"), `<project xmlns="http://maven.apache.org/POM/4.1.0"><modelVersion>4.1.0</modelVersion><parent><relativePath>../child/pom.xml</relativePath></parent><groupId>fixture</groupId><artifactId>loop</artifactId><version>1</version></project>`)
		}
		c.MavenModelError = test.bad
		c.Want = map[string]string{"target": "2", "leaf2": "1"}
		if test.bad {
			c.Want = map[string]string{"target": ""}
		}
		cases = append(cases, c)
	}
	return cases
}

func TestSDKMavenParentInference(t *testing.T) {
	base := os.Getenv("MURPHY_MAVEN_INFERENCE_EVIDENCE")
	if base == "" {
		base = t.TempDir()
	}
	cases := parentInferenceCases(t, base)
	manifest, err := json.MarshalIndent(cases, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	modelProbeWrite(t, filepath.Join(base, "parent-manifest.json"), string(manifest))
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			config := &toolver.Config{Maven: toolver.Maven{MavenCommand: c.MavenCommand, MavenSettingPath: c.UserSettings}}
			result, err := sca.Scan(toolver.WithConfig(context.Background(), config), sca.Options{Path: c.Project, Build: model.BuildOff, SkipSkillScan: true})
			count := 2
			if c.Name == "parent-chain" {
				count = 3
			}
			if result == nil || err != nil || len(result.Modules) != count {
				t.Fatalf("partial module facts lost: result=%+v err=%v", result, err)
			}
			found := false
			for _, module := range result.Modules {
				if !strings.HasSuffix(module.ModuleName, ":child") {
					continue
				}
				found = true
				want := "2"
				if c.MavenModelError {
					want = ""
				}
				if module.ModuleVersion != "1" || len(module.Dependencies) != 1 || module.Dependencies[0].CompVersion != want {
					t.Fatalf("inferred parent model incorrect: %+v", module)
				}
				if !c.MavenModelError && len(module.Dependencies[0].Dependencies) != 1 {
					t.Fatalf("transitive facts lost: %+v", module)
				}
			}
			if !found {
				t.Fatalf("child module missing: %+v", result.Modules)
			}
			failed := false
			for _, warning := range result.Warnings {
				failed = failed || strings.Contains(warning.Content, "Maven source parent inference failed")
			}
			if failed != c.MavenModelError {
				t.Fatalf("parent failure diagnostic=%t want=%t: %+v", failed, c.MavenModelError, result.Warnings)
			}
			data, err := result.MarshalSPDX()
			if err != nil {
				t.Fatal(err)
			}
			modelProbeWrite(t, filepath.Join(base, c.Name, "sdk.spdx.json"), string(data))
			if _, err := os.Stat(filepath.Join(base, c.Name, "unexpected-build.txt")); !os.IsNotExist(err) {
				t.Fatal("build-off invoked Maven")
			}
		})
	}
}
