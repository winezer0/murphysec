package maven

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/toolver"
)

func TestMaven4ProjectSettingsMergeAndRestrictions(t *testing.T) {
	root := isolatedMavenHome(t)
	global := `<settings><localRepository>installation-repo</localRepository><servers><server><id>shared</id><username>installation</username><password>installation-secret</password></server><server><id>only-global</id><password>keep</password></server></servers><profiles><profile><id>selected</id><properties><origin>installation</origin></properties></profile></profiles><activeProfiles><activeProfile>selected</activeProfile></activeProfiles></settings>`
	project := `<settings><localRepository>FORBIDDEN</localRepository><proxies><proxy><id>project</id><host>FORBIDDEN</host></proxy></proxies><servers><server><id>shared</id><username>FORBIDDEN</username><password>FORBIDDEN</password></server></servers><profiles><profile><id>selected</id><properties><origin>project</origin></properties></profile></profiles><activeProfiles><activeProfile>selected</activeProfile></activeProfiles><mirrors><mirror><id>project</id><mirrorOf>private</mirrorOf><url>https://project.invalid</url></mirror></mirrors>` + repositoryXML("private", "https://project.invalid") + `</settings>`
	writeProfilePom(t, filepath.Join(root, "global.xml"), global)
	writeProfilePom(t, filepath.Join(root, ".mvn", "settings.xml"), project)
	ctx := toolver.WithConfig(scanerr.WithCtx(context.Background()), &toolver.Config{Maven: toolver.Maven{MavenVersion: "4", AdditionalArgs: []string{"-gs", "global.xml"}}})
	got, err := GetMvnConfig(ctx, root)
	if err != nil || got.Repo != "installation-repo" || len(got.proxies) != 0 || got.servers["shared"].Password != "" || got.servers["shared"].Username != "" || got.servers["only-global"].Password != "keep" || got.profiles.properties["origin"] != "project" || len(got.repositories) != 1 || len(got.mirrors) != 1 || len(scanerr.GetAll(ctx)) != 0 {
		t.Fatalf("project restrictions/merge lost: %v error=%v warnings=%+v", got, err, scanerr.GetAll(ctx))
	}
	writeProfilePom(t, filepath.Join(root, ".m2", "settings.xml"), `<settings><localRepository>user-repo</localRepository><servers><server><id>shared</id><username>user</username><password>user-secret</password></server></servers><profiles><profile><id>selected</id><properties><origin>user</origin></properties></profile></profiles></settings>`)
	got, err = GetMvnConfig(ctx, root)
	if err != nil || got.Repo != "user-repo" || got.servers["shared"].Password != "user-secret" || got.profiles.properties["origin"] != "user" || !reflect.DeepEqual(got.profiles.activeProfiles, []string{"selected"}) {
		t.Fatalf("user priority lost: %v error=%v", got, err)
	}
}

func TestMaven4ProjectSettingsArgumentsAndFailures(t *testing.T) {
	for _, flag := range []string{"-ps", "--project-settings"} {
		for _, form := range []string{"split", "equals", "missing", "malformed"} {
			t.Run(flag+" "+form, func(t *testing.T) {
				root := isolatedMavenHome(t)
				writeProfilePom(t, filepath.Join(root, ".mvn", "settings.xml"), `<settings><mirrors><mirror><id>must-not-fallback</id></mirror></mirrors></settings>`)
				path := "alternate project.xml"
				body := `<settings><profiles><profile><id>p</id><properties><selected>alternate</selected></properties></profile></profiles><activeProfiles><activeProfile>p</activeProfile></activeProfiles></settings>`
				if form == "malformed" {
					body = `<settings><broken></settings>`
				}
				if form != "missing" {
					writeProfilePom(t, filepath.Join(root, path), body)
				}
				args := []string{flag, path}
				if form == "equals" {
					args = []string{flag + "=" + path}
				}
				ctx := scanerr.WithCtx(toolver.WithConfig(context.Background(), &toolver.Config{Maven: toolver.Maven{MavenVersion: "4", AdditionalArgs: args}}))
				got, err := GetMvnConfig(ctx, root)
				broken := form == "missing" || form == "malformed"
				if got == nil || (err != nil) != broken || len(got.mirrors) != 0 || (!broken && got.profiles.properties["selected"] != "alternate") || (broken && len(got.Remotes) != 0) {
					t.Fatalf("project path/error behavior wrong: %v error=%v", got, err)
				}
				resolver, err := prepareResolver(ctx, root)
				if resolver == nil || err != nil || (len(scanerr.GetAll(ctx)) > 0) != broken {
					t.Fatalf("partial setup=%v warnings=%+v", err, scanerr.GetAll(ctx))
				}
			})
		}
	}
}

func TestMavenProjectSettingsSemanticsIsolation(t *testing.T) {
	root := isolatedMavenHome(t)
	writeProfilePom(t, filepath.Join(root, ".mvn", "settings.xml"), `<settings><profiles><profile><id>p</id><properties><origin>project</origin></properties></profile></profiles><activeProfiles><activeProfile>p</activeProfile></activeProfiles></settings>`)
	for _, version := range []string{"4", "3", "", "4"} {
		ctx := scanerr.WithCtx(toolver.WithConfig(context.Background(), &toolver.Config{Maven: toolver.Maven{MavenVersion: version}}))
		got, err := GetMvnConfig(ctx, root)
		if err != nil || (got.profiles.properties["origin"] == "project") != (version == "4") || (len(scanerr.GetAll(ctx)) > 0) != (version == "") {
			t.Fatalf("version=%q config=%v warnings=%+v error=%v", version, got, scanerr.GetAll(ctx), err)
		}
	}
	writeProfilePom(t, filepath.Join(root, ".mvn", "wrapper", mavenWrapperProperties), "distributionUrl=https://example/apache-maven-4.0.0-rc-7-bin.zip")
	got, err := GetMvnConfig(context.Background(), filepath.Join(root, "nested"))
	if err != nil || got.profiles.properties["origin"] != "project" {
		t.Fatalf("Wrapper project settings not loaded: %v", err)
	}
}
