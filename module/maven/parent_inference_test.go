package maven

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/toolver"
)

func TestSourceParentInferenceUsesProjectEvidence(t *testing.T) {
	for _, test := range []struct {
		name, version string
		want          bool
	}{
		{"explicit4", "4", true}, {"explicit3", "3", false}, {"unknown", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeProfilePom(t, filepath.Join(root, "pom.xml"), `<project><groupId>fixture</groupId><artifactId>root</artifactId><version>${revision}</version><properties><revision>2</revision></properties></project>`)
			childPath := filepath.Join(root, "child", "pom.xml")
			writeProfilePom(t, childPath, `<project><parent/><artifactId>child</artifactId></project>`)
			ctx := toolver.WithConfig(scanerr.WithCtx(context.Background()), &toolver.Config{Maven: toolver.Maven{MavenVersion: test.version}})
			ctx = context.WithValue(ctx, mavenSemanticsKey{}, parseMavenSemantics(test.version))
			source, err := readUnresolvedPomFile(ctx, childPath)
			if err != nil {
				t.Fatal(err)
			}
			resolver := NewPomResolver(ctx, nil)
			if got := resolver.inferSourceParent(ctx, source, map[string]bool{}); got != test.want {
				t.Fatalf("inferred=%t want=%t", got, test.want)
			}
			if test.want {
				resolved := newResolveContext(ctx)
				resolved.resolver = resolver
				pom := resolved.resolveRawModel(ctx, source)
				if pom.GroupId != "fixture" || pom.ArtifactId != "child" || pom.Version != "2" {
					t.Fatalf("identity=%+v", pom.Coordinate)
				}
			} else if len(scanerr.GetAll(ctx)) == 0 {
				t.Fatal("missing evidence diagnostic")
			}
		})
	}
}

func TestExplicitEmptyParentPathNeverReadsLocalParent(t *testing.T) {
	root := t.TempDir()
	writeProfilePom(t, filepath.Join(root, "pom.xml"), `<project>`+fixturePom("parent", "1", `<dependencies>`+fixtureDependency("wrong-local", "1", "")+`</dependencies>`)+`</project>`)
	path := filepath.Join(root, "child", "pom.xml")
	writeProfilePom(t, path, `<project><parent><groupId>fixture</groupId><artifactId>parent</artifactId><version>1</version><relativePath/></parent><artifactId>child</artifactId></project>`)
	ctx := context.Background()
	source, err := readUnresolvedPomFile(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	resolver := mediationResolver(t, ctx, "", fixturePom("parent", "1", `<dependencies>`+fixtureDependency("repository", "1", "")+`</dependencies>`))
	r := newResolveContext(ctx)
	r.resolver = resolver
	pom := r.resolveRawModel(ctx, source)
	deps := pom.ListDependencies()
	if len(deps) != 1 || deps[0].ArtifactID != "repository" {
		t.Fatalf("disabled relativePath read local data: %+v", deps)
	}
}
