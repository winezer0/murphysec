package maven

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/mitchellh/go-homedir"
	"github.com/winezer0/murphysec/v3/env"
	"github.com/winezer0/murphysec/v3/toolver"
)

func isolatedMavenHome(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	t.Setenv("HOME", directory)
	t.Setenv("USERPROFILE", directory)
	t.Setenv("M2_HOME", filepath.Join(directory, ".m2"))
	t.Setenv("MAVEN_HOME", "")
	t.Setenv("PATH", directory)
	workingDirectory := filepath.Join(directory, "work")
	if err := os.Mkdir(workingDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(workingDirectory)
	homedir.Reset()
	t.Cleanup(homedir.Reset)
	return directory
}

func TestGetMvnConfigLocalRepository(t *testing.T) {
	for _, name := range []string{"no settings", "settings without repository", "explicit repository", "user home expression"} {
		t.Run(name, func(t *testing.T) {
			directory := isolatedMavenHome(t)
			want := filepath.Join(directory, ".m2", "repository")
			content := ""
			switch name {
			case "settings without repository":
				content = `<settings/>`
			case "explicit repository":
				want = filepath.Join(directory, "custom-repository")
				content = `<settings><localRepository>` + filepath.ToSlash(want) + `</localRepository></settings>`
			case "user home expression":
				want = filepath.Join(directory, "custom-repository")
				content = `<settings><localRepository>${user.home}/custom-repository</localRepository></settings>`
			}
			settings := filepath.Join(directory, "settings.xml")
			if content != "" {
				if err := os.WriteFile(settings, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			config := &toolver.Config{}
			if content != "" {
				config.Maven.MavenSettingPath = settings
			}
			ctx := toolver.WithConfig(context.Background(), config)
			got, err := GetMvnConfig(ctx, "")
			if err != nil {
				t.Fatal(err)
			}
			if !filepath.IsAbs(got.Repo) || filepath.Clean(got.Repo) != want {
				t.Fatalf("local repository = %q, want %q", got.Repo, want)
			}
			if env.MavenCentral != "" && (len(got.Remotes) != 1 || got.Remotes[0] != env.MavenCentral) {
				t.Fatalf("default remotes changed: %#v", got.Remotes)
			}
		})
	}
}

func TestDefaultLocalRepositoryResolvesTransitivePom(t *testing.T) {
	directory := isolatedMavenHome(t)
	for _, artifact := range []string{"library", "leaf"} {
		path := filepath.Join(directory, ".m2", "repository", "fixture", artifact, "1", artifact+"-1.pom")
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		dependencies := ""
		if artifact == "library" {
			dependencies = `<dependencies><dependency><groupId>fixture</groupId><artifactId>leaf</artifactId><version>1</version></dependency></dependencies>`
		}
		pom := `<project><modelVersion>4.0.0</modelVersion><groupId>fixture</groupId><artifactId>` + artifact + `</artifactId><version>1</version>` + dependencies + `</project>`
		if err := os.WriteFile(path, []byte(pom), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := toolver.WithConfig(context.Background(), &toolver.Config{})
	resolver, err := prepareResolver(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	// Only the configured local repository participates; a wrong default must
	// fail this regression without reaching Maven Central.
	resolver.fetcher.remotes = resolver.fetcher.remotes[:1]
	resolver.fetcher.settings.Remotes = nil
	tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "library", Version: "1"})
	if tree == nil || len(tree.Children) != 1 || tree.Children[0].ArtifactId != "leaf" {
		t.Fatalf("local transitive dependency not resolved: %#v", tree)
	}
}
