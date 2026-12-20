package maven

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/winezer0/murphysec/v3/toolver"
)

func TestMavenSettingsLayersAndHomePaths(t *testing.T) {
	for _, homeVariable := range []string{"M2_HOME", "MAVEN_HOME", "configured command"} {
		t.Run(homeVariable, func(t *testing.T) {
			home := isolatedMavenHome(t)
			install := filepath.Join(home, "maven-install")
			config := &toolver.Config{}
			if homeVariable == "configured command" {
				command := filepath.Join(install, "bin", "mvn")
				writeProfilePom(t, command, "fixture")
				config.Maven.MavenCommand = command
			} else {
				t.Setenv(homeVariable, install)
			}
			writeProfilePom(t, filepath.Join(install, "settings.xml"), `<settings><localRepository>wrong-install-root</localRepository></settings>`)
			writeProfilePom(t, filepath.Join(install, "conf", "settings.xml"), `<settings><localRepository>global-repository</localRepository><servers><server><id>inherited</id><username>global-user</username></server><server><id>overridden</id><username>global-overridden</username><password>global-secret</password></server></servers><mirrors><mirror><id>global</id><mirrorOf>global-repo</mirrorOf><url>https://global.invalid</url></mirror></mirrors><profiles><profile><id>global-profile</id><properties><inherited>global</inherited></properties></profile><profile><id>shared</id><properties><origin>global</origin><globalOnly>discarded</globalOnly></properties></profile></profiles><activeProfiles><activeProfile>global-profile</activeProfile><activeProfile>shared</activeProfile></activeProfiles></settings>`)
			writeProfilePom(t, filepath.Join(home, ".m2", "settings.xml"), `<settings><servers><server><id>overridden</id><username>user</username></server></servers><profiles><profile><id>shared</id><properties><origin>user</origin></properties></profile></profiles><activeProfiles><activeProfile>shared</activeProfile></activeProfiles></settings>`)
			got, err := GetMvnConfig(toolver.WithConfig(context.Background(), config), "")
			if err != nil {
				t.Fatal(err)
			}
			if got.Repo != "global-repository" || got.servers["inherited"].Username != "global-user" || got.servers["overridden"].Username != "user" || got.servers["overridden"].Password != "" {
				t.Fatalf("settings precedence lost: repo=%q servers=%d", got.Repo, len(got.servers))
			}
			if len(got.mirrors) != 1 || got.profiles.properties["origin"] != "user" || got.profiles.properties["globalOnly"] != "" || !reflect.DeepEqual(got.profiles.activeProfiles, []string{"shared", "global-profile"}) {
				t.Fatalf("settings lists were not merged by identity: %+v", got.profiles)
			}
		})
	}
}

func TestMavenExplicitSettingsReplaceOnlyUserLayer(t *testing.T) {
	home := isolatedMavenHome(t)
	install := filepath.Join(home, "install")
	t.Setenv("M2_HOME", install)
	writeProfilePom(t, filepath.Join(install, "conf", "settings.xml"), `<settings><servers><server><id>global</id><username>inherited</username></server></servers></settings>`)
	writeProfilePom(t, filepath.Join(home, ".m2", "settings.xml"), `<settings><localRepository>must-not-read</localRepository></settings>`)
	custom := filepath.Join(home, "custom.xml")
	writeProfilePom(t, custom, `<settings><localRepository>${user.home}/custom</localRepository></settings>`)
	ctx := toolver.WithConfig(context.Background(), &toolver.Config{Maven: toolver.Maven{MavenSettingPath: custom}})
	got, err := GetMvnConfig(ctx, "")
	if err != nil || filepath.Clean(got.Repo) != filepath.Join(home, "custom") || got.servers["global"].Username != "inherited" {
		t.Fatalf("explicit settings did not replace user layer: config=%v err=%v", got, err)
	}
}

func TestMavenSettingsErrorsNeverFallBack(t *testing.T) {
	for _, name := range []string{"missing explicit", "malformed explicit", "directory explicit", "malformed user", "malformed global"} {
		t.Run(name, func(t *testing.T) {
			home := isolatedMavenHome(t)
			config := &toolver.Config{}
			path := filepath.Join(home, "explicit.xml")
			switch name {
			case "malformed user":
				path = filepath.Join(home, ".m2", "settings.xml")
			case "malformed global":
				path = filepath.Join(home, ".m2", "conf", "settings.xml")
			default:
				config.Maven.MavenSettingPath = path
			}
			if name == "directory explicit" {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			} else if name != "missing explicit" {
				writeProfilePom(t, path, `<settings><servers><server><password>PRIVATE-SENTINEL</password></server></servers><broken></settings>`)
			}
			ctx := toolver.WithConfig(context.Background(), config)
			got, err := GetMvnConfig(ctx, "")
			if got == nil || err == nil || len(got.Remotes) != 0 || strings.Contains(err.Error(), "PRIVATE-SENTINEL") {
				t.Fatalf("invalid settings silently accepted or leaked: config=%v err=%v", got, err)
			}
		})
	}
}
