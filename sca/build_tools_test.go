package sca_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/winezer0/murphysec/v3/env"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/sca"
	"github.com/winezer0/murphysec/v3/scanerr"
)

func TestSDKBuildOffSkipsExternalTools(t *testing.T) {
	previous := env.DoNotBuild
	env.DoNotBuild = false
	t.Cleanup(func() { env.DoNotBuild = previous })
	t.Setenv("SCA_VERSION_DIRECTORY_OFFLINE", "true")
	tools := t.TempDir()
	const source = `package main
import("os")
func main(){if err:=os.WriteFile(os.Getenv("MURPHY_BUILD_TEST_LOG"),[]byte("executed"),0600);err!=nil{panic(err)};os.Exit(1)}`
	file := filepath.Join(tools, "main.go")
	if err := os.WriteFile(file, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(tools, "tool")
	command := exec.Command("go", "build", "-o", program, file)
	command.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build stub: %v %s", err, output)
	}
	data, err := os.ReadFile(program)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"mvn", "gradle", "go", "npm", "python", "python3", "sbt", "rebar3", "conan"} {
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		if err := os.WriteFile(filepath.Join(tools, name), data, 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", tools+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, fixture := range []struct{ name, file, content string }{
		{"maven", "pom.xml", `<project><modelVersion>4.0.0</modelVersion><groupId>fixture</groupId><artifactId>app</artifactId><version>1</version></project>`},
		{"gradle", "build.gradle", ""},
		{"go", "go.mod", "module fixture/app\n\ngo 1.24\n"},
		{"npm", "package.json", `{"name":"fixture-app","version":"1.0.0","dependencies":{"leaf":"1.0.0"}}`},
		{"python", "requirements.txt", "leaf==1.0.0\n"},
		{"sbt", "build.sbt", ""},
		{"rebar3", "rebar.config", ""},
		{"conan", "conanfile.txt", "[requires]\n"},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			root := t.TempDir()
			log := filepath.Join(t.TempDir(), "execution.log")
			t.Setenv("MURPHY_BUILD_TEST_LOG", log)
			if err := os.WriteFile(filepath.Join(root, fixture.file), []byte(fixture.content), 0600); err != nil {
				t.Fatal(err)
			}
			result, err := sca.Scan(context.Background(), sca.Options{Path: root, Build: model.BuildOff})
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			if result == nil {
				t.Fatal("local result missing")
			}
			if _, err := os.Stat(log); !os.IsNotExist(err) {
				t.Fatalf("external tool ran with build off: %v", err)
			}
		})
	}
	t.Run("on attempts npm with a reusable lock and keeps fallback", func(t *testing.T) {
		previousInstall := env.DoNotNpmInstall
		env.DoNotNpmInstall = false
		t.Cleanup(func() { env.DoNotNpmInstall = previousInstall })
		root := t.TempDir()
		log := filepath.Join(t.TempDir(), "execution.log")
		t.Setenv("MURPHY_BUILD_TEST_LOG", log)
		for name, content := range map[string]string{
			"package.json":      `{"name":"fixture-app","version":"1.0.0","dependencies":{"leaf":"1.0.0"}}`,
			"package-lock.json": `{"name":"fixture-app","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"fixture-app","version":"1.0.0","dependencies":{"leaf":"1.0.0"}},"node_modules/leaf":{"version":"1.0.0"}}}`,
		} {
			if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
		}
		result, err := sca.Scan(context.Background(), sca.Options{Path: root, Build: model.BuildOn})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(log); err != nil {
			t.Fatalf("npm was not attempted: %v", err)
		}
		found, unmet := false, false
		for _, module := range result.Modules {
			for _, component := range module.ComponentList() {
				if component.CompName == "leaf" && component.CompVersion == "1.0.0" {
					found = true
				}
			}
		}
		for _, warning := range result.Warnings {
			if warning.Kind == scanerr.KindBuildRequirementUnmet {
				unmet = true
			}
		}
		if !found || !unmet {
			t.Fatalf("fallback=%t unmet=%t", found, unmet)
		}
	})
}
