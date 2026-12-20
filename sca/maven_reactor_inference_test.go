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

func reactorInferenceCases(t *testing.T, base string) []mavenModelCase {
	t.Helper()
	var cases []mavenModelCase
	for _, name := range []string{"reactor-plain", "reactor-managed", "reactor-explicit", "reactor-profile", "reactor-classifier", "reactor-legacy", "reactor-missing", "reactor-duplicate-versions", "reactor-duplicate-gav", "reactor-other-group", "reactor-property", "reactor-property-shared", "reactor-parent", "reactor-inherited"} {
		c := prepareModelProbe(t, base, name)
		modules := `<subproject>app</subproject><subproject>lib</subproject>`
		if strings.Contains(name, "duplicate") || name == "reactor-other-group" {
			modules += `<subproject>other</subproject>`
		}
		modelProbeWrite(t, filepath.Join(c.Project, "pom.xml"), strings.ReplaceAll(modelProbeProject("root", "1", `<packaging>pom</packaging><subprojects>`+modules+`</subprojects>`), "4.0.0", "4.1.0"))
		if name == "reactor-inherited" {
			modelProbeWrite(t, filepath.Join(c.Project, "pom.xml"), strings.ReplaceAll(modelProbeProject("root", "1", `<packaging>pom</packaging><subprojects>`+modules+`</subprojects><dependencies>`+modelProbeDependency("lib", "")+`</dependencies>`), "4.0.0", "4.1.0"))
		}
		if name == "reactor-property-shared" {
			modelProbeWrite(t, filepath.Join(c.Project, "pom.xml"), strings.ReplaceAll(modelProbeProject("root", "1", `<packaging>pom</packaging><properties><lib.version>2</lib.version></properties><subprojects>`+modules+`</subprojects>`), "4.0.0", "4.1.0"))
		}
		libBody := `<dependencies>` + modelProbeDependency("target", "2") + `</dependencies>`
		lib := strings.ReplaceAll(modelProbeProject("lib", "2", libBody), "4.0.0", "4.1.0")
		if name == "reactor-property" {
			lib = strings.Replace(lib, `<version>2</version>`, `<version>${lib.version}</version><properties><lib.version>2</lib.version></properties>`, 1)
		}
		if name == "reactor-property-shared" {
			lib = `<project xmlns="http://maven.apache.org/POM/4.1.0"><modelVersion>4.1.0</modelVersion><parent/><artifactId>lib</artifactId><version>${lib.version}</version>` + libBody + `</project>`
		}
		if name == "reactor-parent" {
			lib = `<project xmlns="http://maven.apache.org/POM/4.1.0"><modelVersion>4.1.0</modelVersion><parent/><artifactId>lib</artifactId>` + libBody + `</project>`
		}
		modelProbeWrite(t, filepath.Join(c.Project, "lib", "pom.xml"), lib)
		if strings.Contains(name, "duplicate") || name == "reactor-other-group" {
			version := "3"
			if name == "reactor-duplicate-gav" {
				version = "2"
			}
			other := modelProbeProject("lib", version, libBody)
			if name == "reactor-other-group" {
				other = strings.ReplaceAll(other, "<groupId>fixture</groupId>", "<groupId>other</groupId>")
			}
			modelProbeWrite(t, filepath.Join(c.Project, "other", "pom.xml"), other)
		}
		dep := modelProbeDependency("lib", "")
		if name == "reactor-classifier" {
			dep = strings.Replace(dep, "</dependency>", "<classifier>tests</classifier></dependency>", 1)
		}
		if name == "reactor-explicit" {
			dep = modelProbeDependency("lib", "9")
		}
		if name == "reactor-missing" {
			dep = modelProbeDependency("missing", "")
		}
		body := `<dependencies>` + dep + `</dependencies>`
		if name == "reactor-inherited" {
			body = `<parent/>`
		}
		if name == "reactor-managed" {
			body = `<dependencyManagement><dependencies>` + modelProbeDependency("lib", "9") + `</dependencies></dependencyManagement>` + body
		}
		if name == "reactor-profile" {
			body = `<profiles><profile><id>selected</id><activation><activeByDefault>true</activeByDefault></activation>` + body + `</profile></profiles>`
		}
		app := strings.ReplaceAll(modelProbeProject("app", "1", body), "4.0.0", "4.1.0")
		if name == "reactor-property-shared" {
			app = strings.Replace(app, "<groupId>fixture</groupId>", "<parent/><groupId>fixture</groupId>", 1)
		}
		if name == "reactor-legacy" {
			app = strings.ReplaceAll(app, "4.1.0", "4.0.0")
		}
		modelProbeWrite(t, filepath.Join(c.Project, "app", "pom.xml"), app)
		want := "2"
		if name == "reactor-parent" {
			want = "1"
		}
		if name == "reactor-explicit" {
			want = "9"
		}
		if name == "reactor-profile" || name == "reactor-legacy" || name == "reactor-missing" || name == "reactor-property" || strings.Contains(name, "duplicate") {
			want = ""
			c.MavenModelError = true
		}
		c.Want = map[string]string{"lib": want}
		cases = append(cases, c)
	}
	return cases
}

func TestSDKMavenReactorInference(t *testing.T) {
	base := os.Getenv("MURPHY_MAVEN_INFERENCE_EVIDENCE")
	if base == "" {
		base = t.TempDir()
	}
	cases := reactorInferenceCases(t, base)
	manifest, err := json.MarshalIndent(cases, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	modelProbeWrite(t, filepath.Join(base, "reactor-manifest.json"), string(manifest))
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			config := &toolver.Config{Maven: toolver.Maven{MavenCommand: c.MavenCommand, MavenSettingPath: c.UserSettings}}
			result, err := sca.Scan(toolver.WithConfig(context.Background(), config), sca.Options{Path: c.Project, Build: model.BuildOff, SkipSkillScan: true})
			if result == nil || err != nil {
				t.Fatalf("source audit: result=%+v err=%v", result, err)
			}
			count := 3
			if strings.Contains(c.Name, "duplicate") || c.Name == "reactor-other-group" {
				count = 4
			}
			if len(result.Modules) != count {
				t.Fatalf("module facts collapsed: %+v", result.Modules)
			}
			found := false
			for _, module := range result.Modules {
				if module.ModuleName != "fixture:app" {
					continue
				}
				found = true
				if len(module.Dependencies) != 1 {
					t.Fatalf("app dependencies=%+v", module.Dependencies)
				}
				dep := module.Dependencies[0]
				if dep.CompVersion != c.Want["lib"] {
					t.Fatalf("inferred version=%+v want=%v", dep, c.Want)
				}
				if !c.MavenModelError && c.Name != "reactor-explicit" && (dep.DeclaredVersion != "" || dep.VersionSource != model.VersionSourceResolved || len(dep.Dependencies) != 1) {
					t.Fatalf("inferred facts/provenance lost: %+v", dep)
				}
				if c.MavenModelError && dep.VersionSource != model.VersionSourceUnresolved {
					t.Fatalf("unknown version was guessed: %+v", dep)
				}
				if c.Name == "reactor-classifier" && dep.MavenClassifier != "tests" {
					t.Fatalf("classifier lost: %+v", dep)
				}
			}
			if !found {
				t.Fatal("app module absent")
			}
			if strings.Contains(c.Name, "duplicate") {
				ambiguous := false
				for _, warning := range result.Warnings {
					ambiguous = ambiguous || strings.Contains(warning.Content, "Maven reactor source is ambiguous")
				}
				if !ambiguous {
					t.Fatal("duplicate reactor lacks diagnostic")
				}
			}
			data, err := result.MarshalSPDX()
			if err != nil {
				t.Fatal(err)
			}
			modelProbeWrite(t, filepath.Join(base, c.Name, "sdk.spdx.json"), string(data))
			if !c.MavenModelError && c.Name != "reactor-explicit" {
				var document struct {
					Packages []struct{ Name, VersionInfo, Comment string }
				}
				if err := json.Unmarshal(data, &document); err != nil {
					t.Fatal(err)
				}
				found := false
				for _, pkg := range document.Packages {
					if pkg.Name != "lib" {
						continue
					}
					var evidence map[string]string
					if err := json.Unmarshal([]byte(pkg.Comment), &evidence); err != nil {
						t.Fatal(err)
					}
					found = found || pkg.VersionInfo == c.Want["lib"] && evidence["version_source"] == model.VersionSourceResolved && evidence["declared_version"] == ""
				}
				if !found {
					t.Fatal("export lost inferred version evidence")
				}
			}
			if _, err := os.Stat(filepath.Join(base, c.Name, "unexpected-build.txt")); !os.IsNotExist(err) {
				t.Fatal("build-off invoked Maven")
			}
		})
	}
}
