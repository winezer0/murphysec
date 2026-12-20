package maven

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/toolver"
)

func TestMavenSettingsArgumentPrecedenceAndRelativePaths(t *testing.T) {
	for _, flag := range []string{"-gs", "--global-settings", "-is", "--install-settings", "-s", "--settings"} {
		for _, inline := range []bool{false, true} {
			t.Run(flag+map[bool]string{false: " split", true: " equals"}[inline], func(t *testing.T) {
				home := isolatedMavenHome(t)
				project := filepath.Join(home, "source")
				writeProfilePom(t, filepath.Join(project, "alternate settings.xml"), `<settings><localRepository>selected-repository</localRepository></settings>`)
				args := []string{flag, "alternate settings.xml"}
				if inline {
					args = []string{flag + "=alternate settings.xml"}
				}
				config := &toolver.Config{Maven: toolver.Maven{AdditionalArgs: args}}
				ctx := toolver.WithConfig(context.Background(), config)
				got, err := GetMvnConfig(ctx, project)
				if err != nil || got.Repo != "selected-repository" {
					t.Fatalf("Maven working-directory argument not consumed: %v, %v", got, err)
				}
			})
		}
	}
	for _, last := range []bool{false, true} {
		t.Run(map[bool]string{false: "configured beats prepend", true: "append beats configured"}[last], func(t *testing.T) {
			home := isolatedMavenHome(t)
			for _, name := range []string{"prepend", "configured", "append"} {
				writeProfilePom(t, filepath.Join(home, name+".xml"), `<settings><localRepository>`+name+`</localRepository></settings>`)
			}
			config := &toolver.Config{Maven: toolver.Maven{MavenSettingPath: filepath.Join(home, "configured.xml"), AdditionalPrependArgs: []string{"-s", "prepend.xml"}}}
			want := "configured"
			if last {
				config.Maven.AdditionalArgs = []string{"--settings=append.xml"}
				want = "append"
			}
			got, err := GetMvnConfig(toolver.WithConfig(context.Background(), config), home)
			if err != nil || got.Repo != want {
				t.Fatalf("native argument ordering differs from command: %v, %v", got, err)
			}
		})
	}
}

func TestMavenBrokenSettingsRetainIndependentLayers(t *testing.T) {
	for _, brokenLayer := range []string{"global", "user"} {
		t.Run(brokenLayer, func(t *testing.T) {
			home := isolatedMavenHome(t)
			global := filepath.Join(home, ".m2", "conf", "settings.xml")
			user := filepath.Join(home, ".m2", "settings.xml")
			writeProfilePom(t, global, `<settings><servers><server><id>global</id><password>GLOBAL-SECRET</password></server></servers></settings>`)
			writeProfilePom(t, user, `<settings><localRepository>valid-user-repository</localRepository><servers><server><id>user</id><password>USER-SECRET</password></server></servers></settings>`)
			flag := "-gs"
			wantServer, forbiddenServer := "user", "global"
			if brokenLayer == "user" {
				flag = "-s"
				wantServer, forbiddenServer = "global", "user"
			}
			config := &toolver.Config{Maven: toolver.Maven{AdditionalArgs: []string{flag, "missing.xml"}}}
			ctx := scanerr.WithCtx(toolver.WithConfig(context.Background(), config))
			got, err := GetMvnConfig(ctx, home)
			if got == nil || err == nil || len(got.Remotes) != 0 || got.servers[wantServer].Password == "" || got.servers[forbiddenServer].Password != "" {
				t.Fatalf("independent layer lost or replaced layer fell back: config=%v error=%v", got, err)
			}
			resolver, err := prepareResolver(ctx, home)
			if err != nil || resolver == nil || len(scanerr.GetAll(ctx)) != 1 || scanerr.GetAll(ctx)[0].Kind != scanerr.KindMavenSettingsResolution {
				t.Fatalf("settings error prevented partial resolution or vanished: %v, %+v", err, scanerr.GetAll(ctx))
			}
		})
	}
}

func TestMavenProjectSettingsAreDetectedWithoutLoadingCredentials(t *testing.T) {
	home := isolatedMavenHome(t)
	project := filepath.Join(home, "source")
	writeProfilePom(t, filepath.Join(project, ".mvn", "settings.xml"), `<settings><localRepository>UNTRUSTED</localRepository><servers><server><id>untrusted</id><password>PROJECT-SECRET</password></server></servers><mirrors><mirror><id>untrusted</id><mirrorOf>*</mirrorOf><url>http://untrusted.invalid</url></mirror></mirrors></settings>`)
	ctx := scanerr.WithCtx(context.Background())
	got, err := GetMvnConfig(ctx, filepath.Join(project, "module", "nested"))
	if err != nil || got.Repo == "UNTRUSTED" || len(got.servers) != 0 || len(got.mirrors) != 0 || len(got.Remotes) != 0 {
		t.Fatalf("unsupported project settings altered credentials or network scope: config=%v error=%v", got, err)
	}
	warnings := scanerr.GetAll(ctx)
	if len(warnings) != 1 || warnings[0].Kind != scanerr.KindMavenSettingsUnsupported || strings.Contains(warnings[0].Content, "PROJECT-SECRET") {
		t.Fatalf("unsupported project settings diagnostic missing or leaks data: %+v", warnings)
	}
}

func TestMavenSettingsCancellationIsNotPartialSuccess(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := GetMvnConfig(ctx, "")
	if got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation became partial success: config=%v error=%v", got, err)
	}
}
