package sca_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/sca"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/toolver"
)

func TestSDKMavenRangeSelectionAndExport(t *testing.T) {
	t.Setenv("SCA_VERSION_DIRECTORY_OFFLINE", "true")
	for _, tc := range []struct {
		name, version, want, source string
		gap                         bool
	}{
		{"resolved range", "[1,3)", "2", model.VersionSourceResolved, false},
		{"catalog empty intersection", "[3,4)", "", model.VersionSourceUnresolved, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			project := filepath.Join(base, "project")
			repository := filepath.Join(base, "repository")
			files := map[string]string{
				"project/pom.xml": `<project><modelVersion>4.0.0</modelVersion><groupId>fixture</groupId><artifactId>root</artifactId><version>1</version><dependencies><dependency><groupId>fixture</groupId><artifactId>target</artifactId><version>` + tc.version + `</version><classifier>linux-x86_64</classifier></dependency></dependencies></project>`,
				"repository/fixture/target/maven-metadata-private.xml": `<metadata><versioning><versions><version>1</version><version>2</version></versions></versioning></metadata>`,
				"repository/fixture/target/2/target-2.pom":             `<project><groupId>fixture</groupId><artifactId>target</artifactId><version>2</version><dependencies><dependency><groupId>fixture</groupId><artifactId>leaf</artifactId><version>1</version></dependency></dependencies></project>`,
				"repository/fixture/leaf/1/leaf-1.pom":                 `<project><groupId>fixture</groupId><artifactId>leaf</artifactId><version>1</version></project>`,
				"settings.xml":                                         `<settings><localRepository>` + filepath.ToSlash(repository) + `</localRepository><mirrors><mirror><id>local-only</id><mirrorOf>*</mirrorOf><url>http://127.0.0.1:1</url></mirror></mirrors></settings>`,
			}
			for name, body := range files {
				path := filepath.Join(base, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx := toolver.WithConfig(context.Background(), &toolver.Config{Maven: toolver.Maven{MavenSettingPath: filepath.Join(base, "settings.xml")}})
			result, err := sca.Scan(ctx, sca.Options{Path: project, Build: model.BuildOff})
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Modules) != 1 || len(result.Modules[0].Dependencies) != 1 {
				t.Fatalf("inventory = %+v", result.Modules)
			}
			dep := result.Modules[0].Dependencies[0]
			if dep.CompVersion != tc.want || dep.DeclaredVersion != tc.version || dep.VersionSource != tc.source || dep.MavenClassifier != "linux-x86_64" {
				t.Fatalf("SDK range evidence = %+v", dep)
			}
			wantChildren := 1
			if tc.gap {
				wantChildren = 0
			}
			if len(dep.Dependencies) != wantChildren {
				t.Fatalf("selected descendants = %+v", dep.Dependencies)
			}
			gap := false
			for _, warning := range result.Warnings {
				gap = gap || warning.Kind == scanerr.KindMavenVersionResolution
			}
			if gap != tc.gap {
				t.Fatalf("coverage warnings = %+v", result.Warnings)
			}
			data, err := result.MarshalSPDX()
			if err != nil {
				t.Fatal(err)
			}
			var document struct {
				Packages []struct {
					Name    string `json:"name"`
					Version string `json:"versionInfo"`
					Comment string `json:"comment"`
				} `json:"packages"`
			}
			if err := json.Unmarshal(data, &document); err != nil {
				t.Fatal(err)
			}
			found := false
			for _, pkg := range document.Packages {
				if pkg.Name != "target" {
					continue
				}
				found = true
				var evidence map[string]string
				if err := json.Unmarshal([]byte(pkg.Comment), &evidence); err != nil {
					t.Fatal(err)
				}
				if pkg.Version != tc.want || evidence["declared_version"] != tc.version || evidence["version_source"] != tc.source {
					t.Fatalf("SPDX range evidence = %+v", pkg)
				}
			}
			if !found {
				t.Fatal("known component disappeared from SPDX")
			}
		})
	}
}
