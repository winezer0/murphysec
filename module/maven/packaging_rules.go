package maven

import (
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/winezer0/murphysec/v3/model"
)

var stableBootVersion = regexp.MustCompile(`^[234]\.[0-9]+\.[0-9]+$`)

func knownBootVersion(version string) bool { return stableBootVersion.MatchString(version) }

func packagingDependencyState(plan model.MavenPackagingPlan, config packagingNode, dep model.DependencyItem) string {
	if dep.CompVersion == "" || strings.Contains(dep.CompVersion, "${") || strings.ContainsAny(dep.CompVersion, "[(") {
		return model.PackagingUnknown
	}
	if dep.MavenScope == scopeTest {
		return model.PackagingExpectedExcluded
	}
	if plan.Plugin == bootPlugin {
		return bootDependencyState(plan.Version, config, dep)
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

func bootDependencyState(version string, config packagingNode, dep model.DependencyItem) string {
	if dep.MavenScope == scopeSystem && config.child("includeSystemScope").Value != valueTrue {
		return model.PackagingExpectedExcluded
	}
	if dep.MavenOptional {
		included, known := bootOptionalIncluded(version, config.child("includeOptional").Value)
		if !known {
			return model.PackagingUnknown
		}
		if !included {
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

func bootOptionalIncluded(version, configured string) (bool, bool) {
	if !knownBootVersion(version) {
		return false, false
	}
	parts := strings.Split(version, ".")
	if len(parts) < 3 {
		return false, false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil || major < 2 || major > 4 {
		return false, false
	}
	if configured == "" {
		return major < 4, true
	}
	if configured != valueTrue && configured != valueFalse {
		return false, false
	}
	// includeOptional was introduced in 3.5.7. Older versions always include
	// own optional artifacts and cannot honor a false configuration value.
	if major == 2 {
		return true, configured == valueTrue
	}
	if major == 3 {
		minor, minorErr := strconv.Atoi(parts[1])
		patch, patchErr := strconv.Atoi(parts[2])
		if minorErr != nil || patchErr != nil {
			return false, false
		}
		if minor < 5 || (minor == 5 && patch < 7) {
			return true, configured == valueTrue
		}
	}
	return configured == valueTrue, true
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
