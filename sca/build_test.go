package sca_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/winezer0/murphysec/v4/model"
	"github.com/winezer0/murphysec/v4/sca"
	"github.com/winezer0/murphysec/v4/scanerr"
	"github.com/winezer0/murphysec/v4/toolver"
	"github.com/winezer0/scago/inventory"
)

func TestSDKBuildDefaultsAndValidation(t *testing.T) {
	for _, mode := range []model.BuildMode{"", model.BuildOff, model.BuildAuto, model.BuildOn} {
		t.Run(mode.String(), func(t *testing.T) {
			result, err := sca.Scan(context.Background(), sca.Options{Path: t.TempDir(), Build: mode})
			if err != nil {
				t.Fatal(err)
			}
			want := mode
			if want == "" {
				want = model.BuildAuto
			}
			if result.Task.Build != want {
				t.Fatalf("effective mode=%s want=%s", result.Task.Build, want)
			}
		})
	}
	if _, err := sca.Scan(context.Background(), sca.Options{Path: t.TempDir(), Build: "invalid"}); err == nil {
		t.Fatal("invalid mode accepted")
	}
}

func TestSDKBuildOnRetainsStaticMavenResult(t *testing.T) {
	t.Setenv("SCA_VERSION_DIRECTORY_OFFLINE", "true")
	root := t.TempDir()
	const pom = `<project><modelVersion>4.0.0</modelVersion><groupId>fixture</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency><groupId>fixture</groupId><artifactId>known</artifactId><version>1</version></dependency></dependencies></project>`
	if err := os.WriteFile(filepath.Join(root, "pom.xml"), []byte(pom), 0600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []model.BuildMode{model.BuildOff, model.BuildAuto, model.BuildOn} {
		t.Run(mode.String(), func(t *testing.T) {
			ctx := toolver.WithConfig(context.Background(), &toolver.Config{Maven: toolver.Maven{MavenCommand: filepath.Join(root, "unavailable-maven")}})
			result, err := sca.Scan(ctx, sca.Options{Path: root, Build: mode, Offline: true, SkipSkillScan: true})
			if err != nil {
				t.Fatal(err)
			}
			if result == nil || result.Task == nil {
				t.Fatal("fallback result lost")
			}
			unmet, probeFailure := false, false
			for _, warning := range result.Warnings {
				if warning.Kind == scanerr.KindMavenFailed {
					probeFailure = true
				}
				if warning.Kind == scanerr.KindBuildRequirementUnmet {
					unmet = true
				}
			}
			if probeFailure != (mode != model.BuildOff) {
				t.Fatalf("probe failure disappeared from fallback result: mode=%s warnings=%+v", mode, result.Warnings)
			}
			published, publishErr := result.InventoryResult()
			if publishErr != nil {
				t.Fatal(publishErr)
			}
			if mode != model.BuildOff && published.Status != inventory.StatusPartial {
				t.Fatalf("failed native probe reported complete: %+v", published)
			}
			encoded, err := json.Marshal(published)
			if err != nil {
				t.Fatal(err)
			}
			var restored inventory.Result
			if err := json.Unmarshal(encoded, &restored); err != nil {
				t.Fatal(err)
			}
			retainedReason := false
			for _, diagnostic := range restored.AllDiagnostics() {
				retainedReason = retainedReason || diagnostic.Code == scanerr.KindMavenFailed
			}
			if retainedReason != (mode != model.BuildOff) {
				t.Fatal("published fallback reason did not survive JSON readback")
			}
			found := false
			for _, component := range restored.Document.Components {
				if component.Name == "known" && component.Version == "1" {
					found = true
				}
			}
			if !found {
				t.Fatal("probe failure dropped known static candidate")
			}
			if unmet != (mode == model.BuildOn) {
				t.Fatalf("mode=%s warnings=%v", mode, result.Warnings)
			}
		})
	}
}
