package maven

import (
	"strconv"
	"strings"

	"github.com/winezer0/murphysec/v3/model"
)

const (
	bootIncludeOptional     = "includeOptional"
	boot27Reference         = "https://docs.spring.io/spring-boot/docs/2.7.18/maven-plugin/reference/htmlsingle/#packaging.examples.exclude-dependency"
	boot35Reference         = "https://docs.spring.io/spring-boot/3.5/maven-plugin/packaging.html#includeOptional"
	boot40Reference         = "https://docs.spring.io/spring-boot/4.0/maven-plugin/packaging.html#includeOptional"
	boot41Reference         = "https://docs.spring.io/spring-boot/4.1/maven-plugin/packaging.html#includeOptional"
	boot42Reference         = "https://docs.spring.io/spring-boot/4.2/maven-plugin/packaging.html#includeOptional"
	bootOptionalUnknownNote = "includeOptional cannot be determined from a verified plugin contract and effective configuration."
)

type bootPackagingRule struct {
	major, minor, firstPatch, lastPatch int
	optionalParameter                   bool
	optionalDefault                     string
	name, reference                     string
}

// Explicit bounds are intentional. Extend a release line only after checking
// its repackage contract and adding boundary tests; never infer future behavior
// from the major version. This table is the sole authority for optional rules.
var bootPackagingRules = [...]bootPackagingRule{
	{2, 7, 0, 18, false, valueTrue, "boot-repackage-2.7.0..2.7.18", boot27Reference},
	{3, 5, 0, 6, false, valueTrue, "boot-repackage-3.5.0..3.5.6", boot35Reference},
	{3, 5, 7, 16, true, valueTrue, "boot-repackage-3.5.7..3.5.16", boot35Reference},
	{4, 0, 0, 10, true, valueFalse, "boot-repackage-4.0.0..4.0.10", boot40Reference},
	{4, 1, 0, 3, true, valueFalse, "boot-repackage-4.1.0..4.1.3", boot41Reference},
	{4, 2, 0, 0, true, valueFalse, "boot-repackage-4.2.0", boot42Reference},
}

func findBootPackagingRule(version string) (bootPackagingRule, bool) {
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return bootPackagingRule{}, false
	}
	var numbers [3]int
	for i, part := range parts {
		number, err := strconv.Atoi(part)
		if err != nil || number < 0 || strconv.Itoa(number) != part {
			return bootPackagingRule{}, false
		}
		numbers[i] = number
	}
	for _, rule := range bootPackagingRules {
		if numbers[0] == rule.major && numbers[1] == rule.minor && numbers[2] >= rule.firstPatch && numbers[2] <= rule.lastPatch {
			return rule, true
		}
	}
	return bootPackagingRule{}, false
}

func bootOptionalParameter(version string, configured packagingNode) model.MavenPackagingParameter {
	parameter := model.MavenPackagingParameter{Name: bootIncludeOptional, Source: model.PackagingParameterUnknown}
	if configured.XMLName.Local != "" {
		value := configured.Value
		parameter.ConfiguredValue = &value
	}
	rule, known := findBootPackagingRule(version)
	if !known {
		return parameter
	}
	parameter.Rule, parameter.Reference = rule.name, rule.reference
	if parameter.ConfiguredValue != nil {
		if rule.optionalParameter && (configured.Value == valueTrue || configured.Value == valueFalse) {
			parameter.Value, parameter.Source = configured.Value, model.PackagingParameterExplicit
		}
		return parameter
	}
	parameter.Value, parameter.Source = rule.optionalDefault, model.PackagingParameterDefault
	if !rule.optionalParameter {
		parameter.Source = model.PackagingParameterLegacy
	}
	return parameter
}

func applyBootPackagingRule(plan model.MavenPackagingPlan, config packagingNode, dependencies []model.DependencyItem) model.MavenPackagingPlan {
	parameter := bootOptionalParameter(plan.Version, config.child(bootIncludeOptional))
	plan.Parameters = []model.MavenPackagingParameter{parameter}
	if parameter.Source == model.PackagingParameterUnknown {
		plan.State = model.PackagingUnknown
		plan.Notes = append(plan.Notes, bootOptionalUnknownNote)
		plan.Dependencies = packagingDecisions(dependencies, func(model.DependencyItem) string { return model.PackagingUnknown })
	}
	return plan
}

func bootOptionalValue(plan model.MavenPackagingPlan) string {
	for _, parameter := range plan.Parameters {
		if parameter.Name == bootIncludeOptional {
			return parameter.Value
		}
	}
	return ""
}
