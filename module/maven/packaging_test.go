package maven

import (
	"context"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
)

func packagingFixture(t *testing.T, body string, parents ...string) (*model.MavenPackaging, []model.DependencyItem) {
	t.Helper()
	ctx := context.Background()
	resolver := NewPomResolver(ctx, nil)
	for _, content := range append([]string{fixturePom("root", "1", body)}, parents...) {
		pom, err := parseUnresolvedPom([]byte(`<project><modelVersion>4.0.0</modelVersion>` + content + `</project>`))
		if err != nil {
			t.Fatal(err)
		}
		resolver.addPom(pom)
	}
	pom, err := resolver.ResolvePom(ctx, Coordinate{GroupId: "fixture", ArtifactId: "root", Version: "1"})
	if err != nil {
		t.Fatal(err)
	}
	deps := convDeps(BuildDepTree(ctx, resolver, pom.Coordinate).Children)
	return pom.assessPackaging(deps), deps
}

func packagingPluginXML(group, artifact, version, goal, configuration string) string {
	return `<plugin><groupId>` + group + `</groupId><artifactId>` + artifact + `</artifactId><version>` + version + `</version><configuration>` + configuration + `</configuration><executions><execution><goals><goal>` + goal + `</goal></goals></execution></executions></plugin>`
}

func packagingDependencyStates(assessment *model.MavenPackaging) map[string]string {
	states := map[string]string{}
	for _, plan := range assessment.Plans {
		for _, dependency := range plan.Dependencies {
			states[dependency.Component.CompName] = dependency.State
		}
	}
	return states
}

func TestBootPackagingOptionalDefaultsAndScopes(t *testing.T) {
	for _, test := range []struct{ name, version, config, optional, plan string }{
		{"Boot 3 defaults", "3.5.16", "", model.PackagingExpectedIncluded, model.PackagingConfigured},
		{"Boot 3 override", "3.5.16", `<includeOptional>false</includeOptional>`, model.PackagingExpectedExcluded, model.PackagingConfigured},
		{"Boot 4 defaults", "4.0.6", "", model.PackagingExpectedExcluded, model.PackagingConfigured},
		{"Boot 4 override", "4.1.3", `<includeOptional>true</includeOptional>`, model.PackagingExpectedIncluded, model.PackagingConfigured},
		{"unknown version", "${missing}", "", "", model.PackagingUnknown},
		{"unsupported old option", "3.4.1", `<includeOptional>false</includeOptional>`, model.PackagingUnknown, model.PackagingUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			plugin := packagingPluginXML("org.springframework.boot", "spring-boot-maven-plugin", test.version, "repackage", test.config)
			assessment, deps := packagingFixture(t, `<build><plugins>`+plugin+`</plugins></build><dependencies>`+
				fixtureDependency("optional", "1", `<optional>true</optional>`)+fixtureDependency("provided", "1", `<scope>provided</scope>`)+fixtureDependency("tests", "1", `<scope>test</scope>`)+fixtureDependency("system", "1", `<scope>system</scope><systemPath>/fixture.jar</systemPath>`)+`</dependencies>`)
			if len(deps) != 4 || !deps[0].MavenOptional {
				t.Fatalf("packaging estimate changed dependency facts: %+v", deps)
			}
			if len(assessment.Plans) != 1 || assessment.Plans[0].State != test.plan {
				t.Fatalf("plan = %+v", assessment)
			}
			states := packagingDependencyStates(assessment)
			if test.optional != "" && states["fixture:optional"] != test.optional {
				t.Fatalf("optional = %+v", states)
			}
			if test.plan == model.PackagingConfigured && (states["fixture:provided"] != model.PackagingExpectedIncluded || states["fixture:tests"] != model.PackagingExpectedExcluded || states["fixture:system"] != model.PackagingExpectedExcluded) {
				t.Fatalf("scope estimates incorrect: %+v", states)
			}
		})
	}
}

func TestBootPackagingExecutionExclusionsAndProperties(t *testing.T) {
	plugin := `<plugin><groupId>org.springframework.boot</groupId><artifactId>spring-boot-maven-plugin</artifactId><version>4.0.6</version><configuration><includeOptional>false</includeOptional></configuration><executions><execution><goals><goal>repackage</goal></goals><configuration><includeOptional>true</includeOptional><excludes><exclude><groupId>fixture</groupId><artifactId>excluded</artifactId></exclude></excludes></configuration></execution></executions></plugin>`
	assessment, deps := packagingFixture(t, `<properties><spring-boot.excludeGroupIds>blocked</spring-boot.excludeGroupIds></properties><build><plugins>`+plugin+`</plugins></build><dependencies>`+fixtureDependency("optional", "1", `<optional>true</optional>`)+fixtureDependency("excluded", "1", "")+`<dependency><groupId>blocked</groupId><artifactId>library</artifactId><version>1</version></dependency></dependencies>`)
	states := packagingDependencyStates(assessment)
	if len(deps) != 3 || states["fixture:optional"] != model.PackagingExpectedIncluded || states["fixture:excluded"] != model.PackagingExpectedExcluded || states["blocked:library"] != model.PackagingExpectedExcluded {
		t.Fatalf("nested execution/property rules = %+v", assessment)
	}
}

func TestPackagingManagementAndInheritance(t *testing.T) {
	managed := packagingPluginXML("org.springframework.boot", "spring-boot-maven-plugin", "${boot.version}", "repackage", "")
	parent := fixturePom("parent", "1", `<properties><boot.version>4.0.6</boot.version></properties><build><pluginManagement><plugins>`+managed+`</plugins></pluginManagement></build>`)
	for _, declared := range []bool{false, true} {
		t.Run(map[bool]string{false: "management alone", true: "declared plugin activates management"}[declared], func(t *testing.T) {
			body := `<parent><groupId>fixture</groupId><artifactId>parent</artifactId><version>1</version></parent>`
			if declared {
				body += `<build><plugins><plugin><groupId>org.springframework.boot</groupId><artifactId>spring-boot-maven-plugin</artifactId></plugin></plugins></build>`
			}
			assessment, _ := packagingFixture(t, body, parent)
			want := model.PackagingNotEmbedded
			if declared {
				want = model.PackagingConfigured
			}
			if len(assessment.Plans) != 1 || assessment.Plans[0].State != want {
				t.Fatalf("management activation = %+v", assessment)
			}
			if declared && assessment.Plans[0].Version != "4.0.6" {
				t.Fatalf("inherited plugin version = %+v", assessment)
			}
		})
	}
}

func TestPackagingConservativeUnknownAndSkip(t *testing.T) {
	for _, test := range []struct{ name, plugin, want string }{
		{"ordinary jar", "", model.PackagingNotEmbedded},
		{"skip", packagingPluginXML("org.springframework.boot", "spring-boot-maven-plugin", "4.0.6", "repackage", `<skip>true</skip>`), model.PackagingSkipped},
		{"unresolved option", packagingPluginXML("org.springframework.boot", "spring-boot-maven-plugin", "4.0.6", "repackage", `<includeOptional>${missing}</includeOptional>`), model.PackagingUnknown},
		{"custom layout", packagingPluginXML("org.springframework.boot", "spring-boot-maven-plugin", "4.0.6", "repackage", `<layoutFactory>fixture.Custom</layoutFactory>`), model.PackagingUnknown},
		{"shade default", packagingPluginXML(apachePlugins, "maven-shade-plugin", "3.6.2", "shade", ""), model.PackagingConfigured},
		{"shade minimization", packagingPluginXML(apachePlugins, "maven-shade-plugin", "3.6.2", "shade", `<minimizeJar>true</minimizeJar>`), model.PackagingUnknown},
		{"assembly built-in", packagingPluginXML(apachePlugins, "maven-assembly-plugin", "3.8.0", "single", `<descriptorRefs><descriptorRef>jar-with-dependencies</descriptorRef></descriptorRefs>`), model.PackagingConfigured},
		{"assembly custom", packagingPluginXML(apachePlugins, "maven-assembly-plugin", "3.8.0", "single", `<descriptors><descriptor>custom.xml</descriptor></descriptors>`), model.PackagingUnknown},
		{"custom plugin", packagingPluginXML("fixture", "custom-packager", "1", "package", ""), model.PackagingUnknown},
		{"plugin lifecycle extension", `<plugin><groupId>fixture</groupId><artifactId>custom-extension</artifactId><version>1</version><extensions>true</extensions></plugin>`, model.PackagingUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			assessment, deps := packagingFixture(t, `<build><plugins>`+test.plugin+`</plugins></build><dependencies>`+fixtureDependency("library", "1", "")+`</dependencies>`)
			if len(deps) != 1 || len(assessment.Plans) != 1 || assessment.Plans[0].State != test.want {
				t.Fatalf("assessment = %+v; deps = %+v", assessment, deps)
			}
		})
	}
}

func TestShadeArtifactSelection(t *testing.T) {
	plugin := packagingPluginXML(apachePlugins, "maven-shade-plugin", "3.6.2", "shade", `<artifactSet><excludes><exclude>fixture:excluded</exclude><exclude>*:native:jar:linux-*</exclude></excludes></artifactSet>`)
	assessment, deps := packagingFixture(t, `<build><plugins>`+plugin+`</plugins></build><dependencies>`+fixtureDependency("excluded", "1", "")+fixtureDependency("native", "1", `<classifier>linux-x86_64</classifier>`)+fixtureDependency("kept", "1", `<optional>true</optional>`)+`</dependencies>`)
	states := packagingDependencyStates(assessment)
	if len(deps) != 3 || states["fixture:excluded"] != model.PackagingExpectedExcluded || states["fixture:native"] != model.PackagingExpectedExcluded || states["fixture:kept"] != model.PackagingExpectedIncluded {
		t.Fatalf("artifactSet rules = %+v", assessment)
	}
}

func TestPackagingProfileActivationAndUnknownBoundary(t *testing.T) {
	plugin := packagingPluginXML("org.springframework.boot", "spring-boot-maven-plugin", "4.0.6", "repackage", "")
	for _, test := range []struct{ name, activation, want string }{
		{"active default", `<activeByDefault>true</activeByDefault>`, model.PackagingConfigured},
		{"unknown OS version", `<os><version>unknown-host</version></os>`, model.PackagingUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			assessment, _ := packagingFixture(t, `<profiles><profile><id>packaging</id><activation>`+test.activation+`</activation><build><plugins>`+plugin+`</plugins></build></profile></profiles>`)
			if len(assessment.Plans) != 1 || assessment.Plans[0].State != test.want {
				t.Fatalf("profile packaging = %+v", assessment)
			}
		})
	}
}

func TestPackagingSkipAssemblyAndUnboundBoot(t *testing.T) {
	for _, test := range []struct{ name, plugin, want string }{
		{"assembly skip", packagingPluginXML(apachePlugins, "maven-assembly-plugin", "3.8.0", "single", `<skipAssembly>true</skipAssembly>`), model.PackagingSkipped},
		{"unbound Boot", `<plugin><groupId>org.springframework.boot</groupId><artifactId>spring-boot-maven-plugin</artifactId><version>4.0.6</version></plugin>`, model.PackagingUnknown},
		{"skip with unresolved version", packagingPluginXML("org.springframework.boot", "spring-boot-maven-plugin", "${missing}", "repackage", `<skip>true</skip>`), model.PackagingSkipped},
	} {
		t.Run(test.name, func(t *testing.T) {
			assessment, _ := packagingFixture(t, `<build><plugins>`+test.plugin+`</plugins></build>`)
			if len(assessment.Plans) != 1 || assessment.Plans[0].State != test.want {
				t.Fatalf("plan = %+v", assessment)
			}
		})
	}
}
