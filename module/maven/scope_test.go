package maven

import (
	"context"
	"testing"
)

func TestMavenScopePropagation(t *testing.T) {
	for _, test := range []struct {
		parent, child, want string
	}{
		{"", "", "compile"}, {"compile", "runtime", "runtime"},
		{"runtime", "compile", "runtime"}, {"runtime", "runtime", "runtime"},
		{"provided", "compile", "provided"}, {"provided", "runtime", "provided"},
		{"test", "compile", "test"}, {"test", "runtime", "test"},
		{"compile", "provided", ""}, {"compile", "system", ""},
		{"compile", "test", ""}, {"system", "compile", ""},
	} {
		t.Run(test.parent+"/"+test.child, func(t *testing.T) {
			tree := mediationTree(t, `<dependencies>`+fixtureDependency("left", "1", `<scope>`+test.parent+`</scope>`)+`</dependencies>`,
				fixturePom("left", "1", `<dependencies>`+fixtureDependency("leaf", "1", `<scope>`+test.child+`</scope>`)+`</dependencies>`), fixturePom("leaf", "1", ""))
			if len(tree.Children) != 1 {
				t.Fatalf("direct dependency missing: %+v", tree)
			}
			children := tree.Children[0].Children
			if test.want == "" {
				if len(children) != 0 {
					t.Fatalf("non-transitive scope leaked: %+v", children)
				}
				return
			}
			if len(children) != 1 || children[0].Scope != test.want {
				t.Fatalf("children = %+v, want one with scope %s", children, test.want)
			}
		})
	}
}

func TestMavenOptionalProjectAndConsumerSemantics(t *testing.T) {
	tree := mediationTree(t, `<dependencies>`+fixtureDependency("left", "1", `<optional>true</optional>`)+`</dependencies>`,
		fixturePom("left", "1", `<dependencies>`+fixtureDependency("kept", "1", "")+fixtureDependency("optional-child", "1", `<optional>true</optional>`)+`</dependencies>`), fixturePom("kept", "1", ""))
	if len(tree.Children) != 1 || len(tree.Children[0].Children) != 1 || tree.Children[0].Children[0].ArtifactId != "kept" {
		t.Fatalf("own optional dependency must be included; library optional must not propagate: %+v", tree)
	}
}

func TestMavenDependencyFactsIgnoreArchiveConfiguration(t *testing.T) {
	for _, configuration := range []string{"", `<includeOptional>false</includeOptional>`, `<skip>true</skip><excludes><exclude><groupId>fixture</groupId><artifactId>library</artifactId></exclude></excludes>`} {
		t.Run(configuration, func(t *testing.T) {
			ctx := context.Background()
			resolver := NewPomResolver(ctx, nil)
			root := `<dependencies>` + fixtureDependency("library", "1", `<optional>true</optional>`) + `</dependencies><build><plugins><plugin><groupId>org.springframework.boot</groupId><artifactId>spring-boot-maven-plugin</artifactId><version>4.0.6</version><configuration>` + configuration + `</configuration></plugin></plugins></build>`
			for _, body := range []string{fixturePom("root", "1", root), fixturePom("library", "1", `<dependencies>`+fixtureDependency("leaf", "1", "")+`</dependencies>`), fixturePom("leaf", "1", "")} {
				pom, err := parseUnresolvedPom([]byte(`<project>` + body + `</project>`))
				if err != nil {
					t.Fatal(err)
				}
				resolver.addPom(pom)
			}
			tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
			if len(tree.Children) != 1 || !tree.Children[0].Optional || tree.Children[0].ArtifactId != "library" || len(tree.Children[0].Children) != 1 || tree.Children[0].Children[0].ArtifactId != "leaf" {
				t.Fatalf("archive configuration changed dependency facts: %+v", tree)
			}
		})
	}
}

func TestMavenSharedProductionAndTestPaths(t *testing.T) {
	for _, testFirst := range []bool{true, false} {
		t.Run(map[bool]string{true: "test first", false: "production first"}[testFirst], func(t *testing.T) {
			testDep := fixtureDependency("tests", "1", `<scope>test</scope>`)
			prodDep := fixtureDependency("prod", "1", "")
			root := prodDep + testDep
			if testFirst {
				root = testDep + prodDep
			}
			shared := `<dependencies>` + fixtureDependency("shared", "1", "") + `</dependencies>`
			tree := mediationTree(t, `<dependencies>`+root+`</dependencies>`, fixturePom("tests", "1", shared), fixturePom("prod", "1", shared),
				fixturePom("shared", "1", `<dependencies>`+fixtureDependency("leaf", "1", "")+`</dependencies>`), fixturePom("leaf", "1", ""))
			for _, branch := range tree.Children {
				want := scopeCompile
				if len(branch.Children) != 1 || len(branch.Children[0].Children) != 1 || branch.Children[0].Children[0].Scope != want {
					t.Fatalf("shared descendants lost or scope contaminated: %+v", branch)
				}
			}
			for _, item := range convDeps(tree.Children) {
				if item.DevOnly != (item.CompName == "fixture:tests") || item.Dependencies[0].DevOnly {
					t.Fatalf("effective shared production scope lost: %+v", item)
				}
			}
		})
	}
}

func TestMavenProvidedAndSystemAreNotTestOnly(t *testing.T) {
	for _, scope := range []string{"provided", "system"} {
		t.Run(scope, func(t *testing.T) {
			item := _convDep(Dependency{Coordinate: Coordinate{GroupId: "fixture", ArtifactId: "target", Version: "1"}, Scope: scope})
			if item == nil || item.DevOnly {
				t.Fatalf("%s dependency must not be classified as test-only", scope)
			}
		})
	}
}

func TestMavenRootManagedScopeAndExclusions(t *testing.T) {
	managed := fixtureDependency("shared", "1", `<scope>runtime</scope><exclusions><exclusion><groupId>fixture</groupId><artifactId>excluded</artifactId></exclusion></exclusions>`)
	tree := mediationTree(t, `<dependencyManagement><dependencies>`+managed+`</dependencies></dependencyManagement><dependencies>`+fixtureDependency("left", "1", "")+`</dependencies>`,
		fixturePom("left", "1", `<dependencies>`+fixtureDependency("shared", "1", "")+`</dependencies>`),
		fixturePom("shared", "1", `<dependencies>`+fixtureDependency("excluded", "1", "")+fixtureDependency("leaf", "1", "")+`</dependencies>`), fixturePom("leaf", "1", ""))
	shared := tree.Children[0].Children[0]
	if shared.Scope != "runtime" || len(shared.Children) != 1 || shared.Children[0].ArtifactId != "leaf" || shared.Children[0].Scope != "runtime" {
		t.Fatalf("managed scope/exclusions did not propagate: %+v", shared)
	}
}

func TestMavenDuplicateNettyDeclarationClearsEarlierOptional(t *testing.T) {
	ctx := context.Background()
	resolver := NewPomResolver(ctx, nil)
	quic := func(optional string) string {
		return `<dependency><groupId>io.netty</groupId><artifactId>netty-codec-native-quic</artifactId><version>4.2.19.Final</version><classifier>linux-x86_64</classifier><scope>runtime</scope>` + optional + `</dependency>`
	}
	for _, body := range []string{
		fixturePom("root", "1", `<dependencies>`+fixtureDependency("http3", "1", "")+`</dependencies>`),
		fixturePom("http3", "1", `<dependencies>`+quic(`<optional>true</optional>`)+quic("")+`</dependencies>`),
		`<groupId>io.netty</groupId><artifactId>netty-codec-native-quic</artifactId><version>4.2.19.Final</version>`,
	} {
		pom, err := parseUnresolvedPom([]byte(`<project>` + body + `</project>`))
		if err != nil {
			t.Fatal(err)
		}
		resolver.addPom(pom)
	}
	tree := BuildDepTree(ctx, resolver, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	if len(tree.Children) != 1 || len(tree.Children[0].Children) != 1 || tree.Children[0].Children[0].Classifier != "linux-x86_64" || tree.Children[0].Children[0].Optional {
		t.Fatalf("later non-optional declaration was lost: %+v", tree)
	}
}

func TestConsumerManagementCannotReviveIneligibleDependency(t *testing.T) {
	for _, scope := range []string{scopeTest, scopeProvided, scopeSystem, scopeImport} {
		t.Run(scope, func(t *testing.T) {
			managed := fixtureDependency("target", "2", "<scope>runtime</scope>")
			tree := mediationTree(t, "<dependencyManagement><dependencies>"+managed+"</dependencies></dependencyManagement><dependencies>"+fixtureDependency("left", "1", "")+"</dependencies>",
				fixturePom("left", "1", "<dependencies>"+fixtureDependency("target", "1", "<scope>"+scope+"</scope>")+"</dependencies>"))
			if len(tree.Children) != 1 || len(tree.Children[0].Children) != 0 {
				t.Fatalf("ineligible dependency revived: %+v", tree)
			}
		})
	}
}
