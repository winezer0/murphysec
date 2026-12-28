package sca_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/sca"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/toolver"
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
	const pom = `<project><modelVersion>4.0.0</modelVersion><groupId>fixture</groupId><artifactId>app</artifactId><version>1</version></project>`
	if err := os.WriteFile(filepath.Join(root, "pom.xml"), []byte(pom), 0600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []model.BuildMode{model.BuildOff, model.BuildAuto, model.BuildOn} {
		t.Run(mode.String(), func(t *testing.T) {
			ctx := toolver.WithConfig(context.Background(), &toolver.Config{Maven: toolver.Maven{MavenCommand: filepath.Join(root, "unavailable-maven")}})
			result, err := sca.Scan(ctx, sca.Options{Path: root, Build: mode})
			if err != nil {
				t.Fatal(err)
			}
			if result == nil || result.Task == nil {
				t.Fatal("fallback result lost")
			}
			unmet := false
			for _, warning := range result.Warnings {
				if warning.Kind == scanerr.KindBuildRequirementUnmet {
					unmet = true
				}
			}
			if unmet != (mode == model.BuildOn) {
				t.Fatalf("mode=%s warnings=%v", mode, result.Warnings)
			}
		})
	}
}
