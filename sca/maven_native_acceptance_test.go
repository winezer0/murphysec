package sca_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/winezer0/murphysec/v4/model"
	"github.com/winezer0/murphysec/v4/sca"
	"github.com/winezer0/murphysec/v4/toolver"
	"github.com/winezer0/scago/inventory"
	"github.com/winezer0/scago/sbom"
)

// TestSDKNativeMavenSharedPaths executes only a controlled, committed POM.
// All native tools/settings are explicit; it never reads a production database.
func TestSDKNativeMavenSharedPaths(t *testing.T) {
	command := os.Getenv("MURPHY_NATIVE_MAVEN")
	if command == "" {
		t.Skip("set MURPHY_NATIVE_MAVEN and explicit native tool configuration")
	}
	body, err := os.ReadFile(filepath.Join("..", "module", "maven", "testdata", "native-shared", "pom.xml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, reverse := range []bool{false, true} {
		t.Run(map[bool]string{false: "test-first", true: "compile-first"}[reverse], func(t *testing.T) {
			root := t.TempDir()
			pom := string(body)
			if reverse {
				start, end := strings.Index(pom, "    <dependency>"), strings.LastIndex(pom, "    </dependency>")+len("    </dependency>")
				parts := strings.Split(pom[start:end], "    </dependency>")
				pom = pom[:start] + strings.TrimLeft(parts[1], "\r\n") + "    </dependency>\n" + parts[0] + "    </dependency>" + pom[end:]
			}
			if err := os.WriteFile(filepath.Join(root, "pom.xml"), []byte(pom), 0600); err != nil {
				t.Fatal(err)
			}
			cfg := &toolver.Config{Maven: toolver.Maven{MavenCommand: command, JavaHome: os.Getenv("MURPHY_NATIVE_JAVA_HOME"), MavenSettingPath: os.Getenv("MURPHY_NATIVE_SETTINGS")}}
			if repo := os.Getenv("MURPHY_NATIVE_REPOSITORY"); repo != "" {
				cfg.Maven.AdditionalArgs = []string{"-Dmaven.repo.local=" + repo}
			}
			ctx, cancel := context.WithTimeout(toolver.WithConfig(context.Background(), cfg), 2*time.Minute)
			defer cancel()
			result, err := sca.Scan(ctx, sca.Options{Path: root, Build: model.BuildOn, SkipSkillScan: true})
			if err != nil || result == nil || len(result.Modules) != 1 {
				t.Fatalf("native scan: %v %+v", err, result)
			}
			if len(result.Warnings) != 0 || result.Modules[0].ScanStrategy != model.ScanStrategyNormal {
				t.Fatalf("unexpected fallback/coverage warning: %+v", result.Warnings)
			}
			production := result.ForScope(sca.Scope{ExcludeDev: true})
			published, err := production.InventoryResult()
			if err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(published)
			if err != nil {
				t.Fatal(err)
			}
			var read inventory.Result
			if err := json.Unmarshal(data, &read); err != nil {
				t.Fatal(err)
			}
			assertNativeRuntimeCandidates(t, read.Document)
			data, err = sbom.MarshalCycloneDX(read.Document)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := sbom.Parse(data, sbom.FormatCycloneDXJSON, "native.cdx.json", sbom.DefaultMaxBytes, sbom.DefaultMaxComponents)
			if err != nil {
				t.Fatal(err)
			}
			assertNativeRuntimeCandidates(t, parsed.Document)
		})
	}
}

func assertNativeRuntimeCandidates(t *testing.T, document inventory.Document) {
	t.Helper()
	got := map[string]string{}
	for _, c := range inventory.ForMatching(document).Components {
		got[c.Name] = c.Version
	}
	want := map[string]string{"spring-beans": "4.3.6.RELEASE", "spring-core": "4.3.6.RELEASE", "commons-logging": "1.2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("runtime candidates=%v want=%v", got, want)
	}
}
