package maven

import (
	"path"
	"strings"

	"github.com/winezer0/murphysec/v3/model"
)

func packagingDependencyState(plan model.MavenPackagingPlan, config packagingNode, dep model.DependencyItem) string {
	if dep.CompVersion == "" || strings.Contains(dep.CompVersion, "${") || strings.ContainsAny(dep.CompVersion, "[(") {
		return model.PackagingUnknown
	}
	if dep.MavenScope == scopeTest {
		return model.PackagingExpectedExcluded
	}
	if plan.Plugin == bootPlugin {
		return bootDependencyState(plan, config, dep)
	}
	if dep.MavenScope == scopeProvided || dep.MavenScope == scopeSystem {
		return model.PackagingExpectedExcluded
	}
	if plan.Plugin == shadePlugin {
		state, known := shadeArtifactIncluded(config.child("artifactSet"), dep.Component)
		if !known {
			return model.PackagingUnknown
		}
		if !state {
			return model.PackagingExpectedExcluded
		}
	}
	return model.PackagingExpectedIncluded
}

func bootDependencyState(plan model.MavenPackagingPlan, config packagingNode, dep model.DependencyItem) string {
	if dep.MavenScope == scopeSystem && config.child("includeSystemScope").Value != valueTrue {
		return model.PackagingExpectedExcluded
	}
	if dep.MavenOptional {
		optional := bootOptionalValue(plan)
		if optional == "" {
			return model.PackagingUnknown
		}
		if optional == valueFalse {
			return model.PackagingExpectedExcluded
		}
	}
	if dep.CompName == "org.springframework.boot:spring-boot-devtools" && config.child("excludeDevtools").Value != valueFalse {
		return model.PackagingExpectedExcluded
	}
	if dep.CompName == "org.springframework.boot:spring-boot-docker-compose" && config.child("excludeDockerCompose").Value != valueFalse {
		return model.PackagingExpectedExcluded
	}
	for _, group := range strings.Split(config.child("excludeGroupIds").Value, ",") {
		if strings.TrimSpace(group) != "" && strings.HasPrefix(dep.CompName, strings.TrimSpace(group)+":") {
			return model.PackagingExpectedExcluded
		}
	}
	if bootArtifactMatches(config.child("excludes"), dep.Component) {
		return model.PackagingExpectedExcluded
	}
	if len(config.child("includes").Children) > 0 && !bootArtifactMatches(config.child("includes"), dep.Component) {
		return model.PackagingExpectedExcluded
	}
	return model.PackagingExpectedIncluded
}

func bootArtifactMatches(list packagingNode, component model.Component) bool {
	for _, artifact := range list.Children {
		if component.CompName != artifact.child("groupId").Value+":"+artifact.child("artifactId").Value {
			continue
		}
		classifier := artifact.child("classifier").Value
		if classifier == "" || classifier == component.MavenClassifier {
			return true
		}
	}
	return false
}

func shadeArtifactIncluded(config packagingNode, component model.Component) (bool, bool) {
	typ := component.MavenType
	if typ == "" {
		typ = defaultDependencyType
	}
	parts := strings.Split(component.CompName, ":")
	if len(parts) != 2 {
		return false, false
	}
	coordinate := []string{parts[0], parts[1], typ, component.MavenClassifier}
	excluded, known := shadePatternList(config.child("excludes"), coordinate)
	if !known || excluded {
		return false, known
	}
	if len(config.child("includes").Children) == 0 {
		return true, true
	}
	return shadePatternList(config.child("includes"), coordinate)
}

func shadePatternList(list packagingNode, coordinate []string) (bool, bool) {
	for _, pattern := range list.Children {
		matches, known := shadePattern(pattern.Value, coordinate)
		if !known || matches {
			return matches, known
		}
	}
	return false, true
}

func shadePattern(pattern string, coordinate []string) (bool, bool) {
	if strings.ContainsAny(pattern, "[]\\") {
		return false, false
	}
	parts := strings.Split(pattern, ":")
	if len(parts) < 2 || len(parts) > 4 {
		return false, false
	}
	// Shade's three-part shorthand is group:artifact:classifier.
	if len(parts) == 3 {
		parts = []string{parts[0], parts[1], "*", parts[2]}
	}
	for i, part := range parts {
		matches, err := path.Match(part, coordinate[i])
		if err != nil {
			return false, false
		}
		if !matches {
			return false, true
		}
	}
	return true, true
}
