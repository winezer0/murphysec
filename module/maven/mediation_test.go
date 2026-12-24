package maven

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func mediationTree(t *testing.T, root string, poms ...string) *Dependency {
	t.Helper()
	ctx := context.Background()
	resolver := mediationResolver(t, ctx, root, poms...)
	return BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
}

func mediationResolver(t *testing.T, ctx context.Context, root string, poms ...string) *PomResolver {
	t.Helper()
	resolver := NewPomResolver(ctx, nil)
	for _, body := range append([]string{`<groupId>fixture</groupId><artifactId>root</artifactId><version>1</version>` + root}, poms...) {
		project, err := parsePom(strings.NewReader(`<project><modelVersion>4.0.0</modelVersion>` + body + `</project>`))
		if err != nil {
			t.Fatal(err)
		}
		resolver.addPom(&UnresolvedPom{Project: project})
	}
	return resolver
}

func fixtureDependency(artifact, version, extra string) string {
	return `<dependency><groupId>fixture</groupId><artifactId>` + artifact + `</artifactId><version>` + version + `</version>` + extra + `</dependency>`
}

func fixturePom(artifact, version, body string) string {
	return `<groupId>fixture</groupId><artifactId>` + artifact + `</artifactId><version>` + version + `</version>` + body
}

func TestMavenVersionMediation(t *testing.T) {
	for _, test := range []struct {
		name, root, left, right, want string
	}{
		{"nearest", fixtureDependency("left", "1", "") + fixtureDependency("target", "3", ""), fixtureDependency("target", "2", ""), "", "3"},
		{"equal depth first", fixtureDependency("left", "1", "") + fixtureDependency("right", "1", ""), fixtureDependency("target", "2", ""), fixtureDependency("target", "3", ""), "2"},
		{"equal depth reversed", fixtureDependency("right", "1", "") + fixtureDependency("left", "1", ""), fixtureDependency("target", "2", ""), fixtureDependency("target", "3", ""), "3"},
	} {
		t.Run(test.name, func(t *testing.T) {
			tree := mediationTree(t, `<dependencies>`+test.root+`</dependencies>`,
				fixturePom("left", "1", `<dependencies>`+test.left+`</dependencies>`),
				fixturePom("right", "1", `<dependencies>`+test.right+`</dependencies>`))
			var visit func(Dependency)
			found := 0
			visit = func(dep Dependency) {
				if dep.ArtifactId == "target" {
					found++
					if dep.Version != test.want {
						t.Fatalf("target version = %s, want %s", dep.Version, test.want)
					}
				}
				for _, child := range dep.Children {
					visit(child)
				}
			}
			visit(*tree)
			if found != 2 {
				t.Fatalf("target occurrences = %d, want 2", found)
			}
		})
	}
}

func TestMavenMissingVersionDoesNotMediateConcretePaths(t *testing.T) {
	tree := mediationTree(t, `<dependencies>`+fixtureDependency("target", "", "")+fixtureDependency("left", "1", "")+`</dependencies>`,
		fixturePom("left", "1", `<dependencies>`+fixtureDependency("target", "2", "")+`</dependencies>`), fixturePom("target", "2", ""))
	if tree.Children[0].Version != "" || tree.Children[1].Children[0].Version != "2" {
		t.Fatalf("missing direct declaration changed concrete transitive fact: %+v", tree)
	}
	if tree.Children[1].Children[0].DeclaredVersion != "2" {
		t.Fatal("transitive version declaration lost")
	}
}

func TestMavenDuplicateBOMImportUsesFirstImport(t *testing.T) {
	for _, versions := range [][2]string{{"2", "3"}, {"3", "2"}} {
		t.Run(versions[0]+"_then_"+versions[1], func(t *testing.T) {
			imports := fixtureDependency("bom", versions[0], `<type>pom</type><scope>import</scope>`) + fixtureDependency("bom", versions[1], `<type>pom</type><scope>import</scope>`)
			tree := mediationTree(t, `<dependencies>`+fixtureDependency("left", "1", "")+`</dependencies>`,
				fixturePom("left", "1", `<dependencyManagement><dependencies>`+imports+`</dependencies></dependencyManagement><dependencies>`+fixtureDependency("target", "", "")+`</dependencies>`),
				fixturePom("bom", "2", `<packaging>pom</packaging><dependencyManagement><dependencies>`+fixtureDependency("target", "2", "")+`</dependencies></dependencyManagement>`),
				fixturePom("bom", "3", `<packaging>pom</packaging><dependencyManagement><dependencies>`+fixtureDependency("target", "3", "")+`</dependencies></dependencyManagement>`),
				fixturePom("target", "2", ""), fixturePom("target", "3", ""))
			if got := tree.Children[0].Children[0].Version; got != versions[0] {
				t.Fatalf("duplicate imported BOM selected %s, want first import %s", got, versions[0])
			}
		})
	}
}

func TestMavenManagedFastjsonRetainsOnlyEffectiveVersion(t *testing.T) {
	dep := func(version string) string {
		return `<dependency><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId><version>` + version + `</version></dependency>`
	}
	tree := mediationTree(t, `<dependencyManagement><dependencies>`+dep("1.2.84")+`</dependencies></dependencyManagement><dependencies>`+fixtureDependency("japidocs", "1.4.4", "")+`</dependencies>`,
		fixturePom("japidocs", "1.4.4", `<dependencies>`+dep("1.2.70")+`</dependencies>`),
		`<groupId>com.alibaba</groupId><artifactId>fastjson</artifactId><version>1.2.70</version><dependencies>`+fixtureDependency("old-only", "1", "")+`</dependencies>`,
		`<groupId>com.alibaba</groupId><artifactId>fastjson</artifactId><version>1.2.84</version><dependencies>`+fixtureDependency("chosen-only", "1", "")+`</dependencies>`, fixturePom("chosen-only", "1", ""))
	fastjson := tree.Children[0].Children[0]
	if fastjson.Name() != "com.alibaba:fastjson" || fastjson.Version != "1.2.84" || len(fastjson.Children) != 1 || fastjson.Children[0].ArtifactId != "chosen-only" {
		t.Fatalf("managed version or selected POM descendants incorrect: %+v", fastjson)
	}
}

func TestMavenRootManagementOverridesTransitiveVersion(t *testing.T) {
	tree := mediationTree(t, `<dependencyManagement><dependencies>`+fixtureDependency("target", "3", "")+`</dependencies></dependencyManagement><dependencies>`+fixtureDependency("left", "1", "")+`</dependencies>`,
		fixturePom("left", "1", `<dependencies>`+fixtureDependency("target", "2", "")+`</dependencies>`))
	if got := tree.Children[0].Children[0].Version; got != "3" {
		t.Fatalf("managed transitive version = %s, want 3", got)
	}
}

func TestMavenMediationCoordinateBoundaries(t *testing.T) {
	tree := mediationTree(t, `<dependencies><dependency><groupId>ab</groupId><artifactId>c</artifactId><version>1</version></dependency><dependency><groupId>a</groupId><artifactId>bc</artifactId><version>2</version></dependency></dependencies>`)
	if len(tree.Children) != 2 || tree.Children[1].Version != "2" {
		t.Fatalf("different GA coordinates collided: %+v", tree.Children)
	}
}

func TestMavenPlatformIdentitySurvivesModel(t *testing.T) {
	tree := mediationTree(t, `<dependencies>`+
		fixtureDependency("native", "1", `<classifier>linux-x86_64</classifier>`)+
		fixtureDependency("native", "2", `<type>jar</type><classifier>osx-aarch_64</classifier>`)+
		fixtureDependency("native", "3", `<type>test-jar</type>`)+`</dependencies>`)
	data, err := json.Marshal(convDeps(tree.Children))
	if err != nil {
		t.Fatal(err)
	}
	var items []map[string]any
	if err := json.Unmarshal(data, &items); err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 || items[0]["maven_classifier"] != "linux-x86_64" || items[1]["comp_version"] != "2" || items[1]["maven_classifier"] != "osx-aarch_64" || items[2]["maven_type"] != "test-jar" || items[2]["comp_version"] != "3" {
		t.Fatalf("platform identities lost: %s", data)
	}
}

func TestMavenDefaultJarManagementIdentity(t *testing.T) {
	tree := mediationTree(t, `<dependencyManagement><dependencies>`+fixtureDependency("target", "3", `<type>jar</type>`)+`</dependencies></dependencyManagement><dependencies>`+fixtureDependency("target", "", "")+`</dependencies>`)
	if len(tree.Children) != 1 || tree.Children[0].Version != "3" {
		t.Fatalf("default jar did not match explicit jar management: %+v", tree.Children)
	}
}

func TestMavenChildManagementOverridesParent(t *testing.T) {
	tree := mediationTree(t, `<parent><groupId>fixture</groupId><artifactId>parent</artifactId><version>1</version></parent><dependencyManagement><dependencies>`+fixtureDependency("target", "3", "")+`</dependencies></dependencyManagement><dependencies>`+fixtureDependency("target", "", "")+`</dependencies>`,
		fixturePom("parent", "1", `<dependencyManagement><dependencies>`+fixtureDependency("target", "2", "")+`</dependencies></dependencyManagement>`))
	if len(tree.Children) != 1 || tree.Children[0].Version != "3" {
		t.Fatalf("child management did not override parent: %+v", tree.Children)
	}
}

func TestMavenManagementMatchesResolvedClassifier(t *testing.T) {
	tree := mediationTree(t, `<properties><platform>linux-x86_64</platform></properties><dependencyManagement><dependencies>`+fixtureDependency("target", "3", `<classifier>${platform}</classifier>`)+`</dependencies></dependencyManagement><dependencies>`+fixtureDependency("target", "", `<type>jar</type><classifier>linux-x86_64</classifier>`)+`</dependencies>`)
	if len(tree.Children) != 1 || tree.Children[0].Version != "3" || tree.Children[0].Classifier != "linux-x86_64" {
		t.Fatalf("resolved classifier did not match management: %+v", tree.Children)
	}
}
