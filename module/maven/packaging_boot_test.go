package maven

import (
	"encoding/xml"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
)

func TestBootPackagingDoesNotExtrapolateVersions(t *testing.T) {
	for _, version := range []string{"2.7.19", "3.5.17", "3.99.0", "4.0.11", "4.1.4", "4.2.1", "4.99.0", "5.0.0", "4.0.6-SNAPSHOT", "4.0.0-RC1", "${missing}", "", "[4.0,5.0)", "04.0.6"} {
		t.Run(version, func(t *testing.T) {
			for _, configuration := range []string{"", `<includeOptional>true</includeOptional>`, `<includeOptional>false</includeOptional>`} {
				plugin := packagingPluginXML("org.springframework.boot", "spring-boot-maven-plugin", version, "repackage", configuration)
				assessment, deps := packagingFixture(t, `<build><plugins>`+plugin+`</plugins></build><dependencies>`+fixtureDependency("optional", "1", `<optional>true</optional>`)+`</dependencies>`)
				if len(deps) != 1 || !deps[0].MavenOptional || len(assessment.Plans) != 1 || assessment.Plans[0].State != model.PackagingUnknown {
					t.Fatalf("unverified plugin %q config %q inferred a result or removed facts: %+v, %+v", version, configuration, assessment, deps)
				}
				plan := assessment.Plans[0]
				if plan.Version != version || len(plan.Parameters) != 1 || plan.Parameters[0].Source != model.PackagingParameterUnknown || plan.Parameters[0].Value != "" || packagingDependencyStates(assessment)["fixture:optional"] != model.PackagingUnknown {
					t.Fatalf("unknown plugin gained a value or lost evidence: %+v", plan)
				}
			}
		})
	}
}

func TestBootOptionalRuleEvidence(t *testing.T) {
	for _, test := range []struct {
		version, configuration, value, source, rule string
	}{
		{"2.7.0", "omitted", "true", model.PackagingParameterLegacy, "boot-repackage-2.7.0..2.7.18"},
		{"2.7.18", "omitted", "true", model.PackagingParameterLegacy, "boot-repackage-2.7.0..2.7.18"},
		{"3.5.0", "omitted", "true", model.PackagingParameterLegacy, "boot-repackage-3.5.0..3.5.6"},
		{"3.5.6", "omitted", "true", model.PackagingParameterLegacy, "boot-repackage-3.5.0..3.5.6"},
		{"3.5.6", "true", "", model.PackagingParameterUnknown, "boot-repackage-3.5.0..3.5.6"},
		{"3.5.6", "false", "", model.PackagingParameterUnknown, "boot-repackage-3.5.0..3.5.6"},
		{"3.5.7", "omitted", "true", model.PackagingParameterDefault, "boot-repackage-3.5.7..3.5.16"},
		{"3.5.16", "false", "false", model.PackagingParameterExplicit, "boot-repackage-3.5.7..3.5.16"},
		{"4.0.0", "omitted", "false", model.PackagingParameterDefault, "boot-repackage-4.0.0..4.0.10"},
		{"4.0.10", "true", "true", model.PackagingParameterExplicit, "boot-repackage-4.0.0..4.0.10"},
		{"4.1.0", "omitted", "false", model.PackagingParameterDefault, "boot-repackage-4.1.0..4.1.3"},
		{"4.1.3", "false", "false", model.PackagingParameterExplicit, "boot-repackage-4.1.0..4.1.3"},
		{"4.2.0", "omitted", "false", model.PackagingParameterDefault, "boot-repackage-4.2.0"},
		{"4.0.6", "", "", model.PackagingParameterUnknown, "boot-repackage-4.0.0..4.0.10"},
		{"4.0.6", "${unresolved}", "", model.PackagingParameterUnknown, "boot-repackage-4.0.0..4.0.10"},
		{"4.0.6", "invalid", "", model.PackagingParameterUnknown, "boot-repackage-4.0.0..4.0.10"},
		{"5.0.0", "true", "", model.PackagingParameterUnknown, ""},
		{"3.4.1", "omitted", "", model.PackagingParameterUnknown, ""},
		{"1.5.22", "omitted", "", model.PackagingParameterUnknown, ""},
		{"4.0.-1", "omitted", "", model.PackagingParameterUnknown, ""},
		{"4.0.+1", "omitted", "", model.PackagingParameterUnknown, ""},
		{"4.0.99999999999999999999", "omitted", "", model.PackagingParameterUnknown, ""},
	} {
		t.Run(test.version+"/"+test.configuration, func(t *testing.T) {
			var config packagingNode
			if test.configuration != "omitted" {
				config = packagingNode{XMLName: xml.Name{Local: "includeOptional"}, Value: test.configuration}
			}
			parameter := bootOptionalParameter(test.version, config)
			if parameter.Name != "includeOptional" || parameter.Value != test.value || parameter.Source != test.source || parameter.Rule != test.rule || (parameter.Reference != "") != (test.rule != "") {
				t.Fatalf("parameter evidence = %+v", parameter)
			}
			if test.configuration == "omitted" {
				if parameter.ConfiguredValue != nil {
					t.Fatalf("omitted option gained explicit configuration: %+v", parameter)
				}
			} else if parameter.ConfiguredValue == nil || *parameter.ConfiguredValue != test.configuration {
				t.Fatalf("explicit configuration lost: %+v", parameter)
			}
		})
	}
}

func TestBootPackagingUsesEffectivePluginConfiguration(t *testing.T) {
	managed := packagingPluginXML("org.springframework.boot", "spring-boot-maven-plugin", "${plugin.version}", "repackage", `<includeOptional>${optional.flag}</includeOptional>`)
	parent := fixturePom("parent", "1", `<properties><plugin.version>4.0.6</plugin.version><optional.flag>false</optional.flag></properties><build><pluginManagement><plugins>`+managed+`</plugins></pluginManagement></build>`)
	base := `<parent><groupId>fixture</groupId><artifactId>parent</artifactId><version>1</version></parent><build><plugins><plugin><groupId>org.springframework.boot</groupId><artifactId>spring-boot-maven-plugin</artifactId></plugin></plugins></build><dependencies>` + fixtureDependency("optional", "1", `<optional>true</optional>`) + `</dependencies>`
	for _, test := range []struct{ name, extra, version, value, state string }{
		{"parent management", "", "4.0.6", "false", model.PackagingExpectedExcluded},
		{"child properties", `<properties><plugin.version>3.5.16</plugin.version><optional.flag>true</optional.flag><spring-boot.version>5.0.0</spring-boot.version></properties>`, "3.5.16", "true", model.PackagingExpectedIncluded},
		{"active profile properties", `<profiles><profile><id>packaging</id><activation><activeByDefault>true</activeByDefault></activation><properties><plugin.version>4.1.3</plugin.version><optional.flag>true</optional.flag></properties></profile></profiles>`, "4.1.3", "true", model.PackagingExpectedIncluded},
	} {
		t.Run(test.name, func(t *testing.T) {
			assessment, deps := packagingFixture(t, base+test.extra, parent)
			if len(deps) != 1 || len(assessment.Plans) != 1 || assessment.Plans[0].Version != test.version || assessment.Plans[0].State != model.PackagingConfigured || packagingDependencyStates(assessment)["fixture:optional"] != test.state {
				t.Fatalf("effective plugin/configuration not used: %+v", assessment)
			}
			parameters := assessment.Plans[0].Parameters
			if len(parameters) != 1 || parameters[0].ConfiguredValue == nil || *parameters[0].ConfiguredValue != test.value || parameters[0].Value != test.value || parameters[0].Source != model.PackagingParameterExplicit {
				t.Fatalf("effective configuration evidence lost: %+v", parameters)
			}
		})
	}
}
