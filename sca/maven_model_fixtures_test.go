package sca_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/winezer0/murphysec/v3/scanerr"
)

// One manifest supplies the SDK probes and the external CLI/Maven comparison.
type mavenModelCase struct {
	Name            string            `json:"name"`
	Project         string            `json:"project"`
	Repository      string            `json:"repository"`
	UserSettings    string            `json:"user_settings"`
	MavenCommand    string            `json:"maven_command"`
	GlobalSettings  string            `json:"global_settings"`
	Args            []string          `json:"args"`
	Want            map[string]string `json:"want"`
	NativeWant      map[string]string `json:"native_want,omitempty"`
	WantDiagnostic  string            `json:"want_diagnostic,omitempty"`
	MavenModelError bool              `json:"maven_model_error"`
}

func modelProbeWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func modelProbeProject(artifact, version, body string) string {
	return `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>fixture</groupId><artifactId>` + artifact + `</artifactId><version>` + version + `</version>` + body + `</project>`
}

func modelProbeDependency(artifact, version string) string {
	value := ""
	if version != "" {
		value = `<version>` + version + `</version>`
	}
	return `<dependency><groupId>fixture</groupId><artifactId>` + artifact + `</artifactId>` + value + `</dependency>`
}

func modelProbeProfile(version string) string {
	if version == "" {
		return ""
	}
	return `<profiles><profile><id>selected</id><properties><selected.version>` + version + `</selected.version></properties></profile></profiles><activeProfiles><activeProfile>selected</activeProfile></activeProfiles>`
}

func prepareModelProbe(t *testing.T, base, name string) mavenModelCase {
	t.Helper()
	root := filepath.Join(base, name)
	c := mavenModelCase{
		Name: name, Project: filepath.Join(root, "project"), Repository: filepath.Join(root, "repository"),
		UserSettings: filepath.Join(root, "user.xml"), MavenCommand: filepath.Join(root, "installation", "bin", "mvn.cmd"),
		GlobalSettings: filepath.Join(root, "installation", "conf", "settings.xml"),
		Want:           map[string]string{"target": "2", "leaf2": "1"},
	}
	// A native build-off scan must never execute the configured command.
	modelProbeWrite(t, c.MavenCommand, "@echo off\r\necho invoked>\""+filepath.Join(root, "unexpected-build.txt")+"\"\r\nexit /b 1\r\n")
	modelProbeWrite(t, c.GlobalSettings, `<settings/>`)
	modelProbeWrite(t, filepath.Join(c.Project, ".mvn", "wrapper", "maven-wrapper.properties"), "distributionUrl=https://fixture.invalid/apache-maven-4.0.0-rc-7-bin.zip\n")
	modelProbeWrite(t, c.UserSettings, `<settings><localRepository>`+filepath.ToSlash(c.Repository)+`</localRepository><mirrors><mirror><id>local-only</id><mirrorOf>*</mirrorOf><url>http://127.0.0.1:1</url></mirror></mirrors></settings>`)
	for _, version := range []string{"1", "2"} {
		for artifact, body := range map[string]string{
			"target": `<dependencies>` + modelProbeDependency("leaf"+version, "1") + `</dependencies>`,
			"parent": `<packaging>pom</packaging><properties><managed.version>` + version + `</managed.version></properties><dependencyManagement><dependencies>` + modelProbeDependency("target", "${managed.version}") + `</dependencies></dependencyManagement>`,
			"bom":    `<packaging>pom</packaging><dependencyManagement><dependencies>` + modelProbeDependency("target", version) + `</dependencies></dependencyManagement>`,
		} {
			modelProbeWrite(t, filepath.Join(c.Repository, "fixture", artifact, version, artifact+"-"+version+".pom"), modelProbeProject(artifact, version, body))
		}
		modelProbeWrite(t, filepath.Join(c.Repository, "fixture", "leaf"+version, "1", "leaf"+version+"-1.pom"), modelProbeProject("leaf"+version, "1", ""))
	}
	for _, artifact := range []string{"parent", "bom"} {
		metadata := `<metadata><groupId>fixture</groupId><artifactId>` + artifact + `</artifactId><versioning><release>2</release><versions><version>1</version><version>2</version></versions><lastUpdated>20261220000000</lastUpdated></versioning></metadata>`
		modelProbeWrite(t, filepath.Join(c.Repository, "fixture", artifact, "maven-metadata-local.xml"), metadata)
	}
	return c
}

func modelRangeProbes(t *testing.T, base string) []mavenModelCase {
	t.Helper()
	var cases []mavenModelCase
	for _, kind := range []string{"parent", "bom"} {
		for _, test := range []struct{ name, version string }{{"fixed", "2"}, {"range", "[1,3)"}, {"hard-pin", "[2]"}, {"no-match", "[3,4)"}, {"no-catalog", "[1,3)"}} {
			c := prepareModelProbe(t, base, kind+"-"+test.name)
			body := `<dependencies>` + modelProbeDependency("target", "") + `</dependencies>`
			if kind == "parent" {
				body = `<parent><groupId>fixture</groupId><artifactId>parent</artifactId><version>` + test.version + `</version><relativePath/></parent>` + body
			} else {
				// Import is a model dependency, not an ordinary graph dependency.
				body = `<dependencyManagement><dependencies><dependency><groupId>fixture</groupId><artifactId>bom</artifactId><version>` + test.version + `</version><type>pom</type><scope>import</scope></dependency></dependencies></dependencyManagement><dependencies>` + modelProbeDependency("target", "") + `</dependencies>`
			}
			if test.name == "no-match" || test.name == "no-catalog" {
				c.MavenModelError = true
				c.Want = map[string]string{"target": ""}
			}
			if test.name == "no-catalog" {
				if err := os.Remove(filepath.Join(c.Repository, "fixture", kind, "maven-metadata-local.xml")); err != nil {
					t.Fatal(err)
				}
			}
			modelProbeWrite(t, filepath.Join(c.Project, "pom.xml"), modelProbeProject("root", "1", body))
			cases = append(cases, c)
		}
	}
	return cases
}

func modelSettingsProbes(t *testing.T, base string) []mavenModelCase {
	t.Helper()
	var cases []mavenModelCase
	for _, test := range []struct{ name, flag string }{
		{"global-default", ""}, {"project-settings", "project"}, {"project-over-installation", "project-over-installation"},
		{"user-over-project", "user-over-project"}, {"global-short", "-gs"}, {"global-long", "--global-settings"},
		{"installation-short", "-is"}, {"installation-long", "--install-settings"}, {"global-missing", "missing"},
	} {
		c := prepareModelProbe(t, base, test.name)
		modelProbeWrite(t, filepath.Join(c.Project, "pom.xml"), modelProbeProject("root", "1", `<properties><selected.version>1</selected.version></properties><dependencies>`+modelProbeDependency("target", "${selected.version}")+`</dependencies>`))
		switch test.flag {
		case "":
			modelProbeWrite(t, c.GlobalSettings, `<settings>`+modelProbeProfile("2")+`</settings>`)
		case "project", "project-over-installation", "user-over-project":
			modelProbeWrite(t, filepath.Join(c.Project, ".mvn", "settings.xml"), `<settings><localRepository>`+filepath.ToSlash(filepath.Join(c.Project, "must-not-use"))+`</localRepository><servers><server><id>project-secret</id><username>synthetic-only</username><password>synthetic-only</password></server></servers>`+modelProbeProfile("2")+`</settings>`)
			if test.flag != "project" {
				modelProbeWrite(t, c.GlobalSettings, `<settings>`+modelProbeProfile("1")+`</settings>`)
			}
			if test.flag == "user-over-project" {
				data, err := os.ReadFile(c.UserSettings)
				if err != nil {
					t.Fatal(err)
				}
				modelProbeWrite(t, c.UserSettings, string(data[:len(data)-len(`</settings>`)])+modelProbeProfile("1")+`</settings>`)
				c.Want = map[string]string{"target": "1", "leaf1": "1"}
			}
		default:
			modelProbeWrite(t, c.GlobalSettings, `<settings>`+modelProbeProfile("1")+`</settings>`)
			alternate := filepath.Join(c.Project, "alternate global.xml")
			if test.flag == "missing" {
				c.Args = []string{"-gs", "missing-global.xml"}
				c.MavenModelError = true
				c.Want = nil
				c.NativeWant = map[string]string{"target": "1", "leaf1": "1"}
				c.WantDiagnostic = scanerr.KindMavenSettingsResolution
			} else {
				modelProbeWrite(t, alternate, `<settings>`+modelProbeProfile("2")+`</settings>`)
				c.Args = []string{test.flag, "alternate global.xml"}
			}
		}
		cases = append(cases, c)
	}
	return cases
}
