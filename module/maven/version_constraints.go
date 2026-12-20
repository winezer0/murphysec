package maven

import (
	"context"
	"strings"

	"deps.dev/util/semver"
	"github.com/winezer0/murphysec/v3/internal/versionaudit"
	"github.com/winezer0/murphysec/v3/model"
)

const (
	mavenRangeConflict  = "Maven version requirements have no matching version"
	mavenRangeInvalid   = "Maven version requirement is invalid"
	mavenRangeCatalog   = "Maven version catalog unavailable"
	mavenVersionMissing = "Maven dependency version unavailable"
)

type versionRequirement struct {
	version string
	ctx     context.Context
}

type versionChoice struct {
	version  string
	resolved bool
	issue    string
}

func (c versionChoice) source() string {
	if !c.resolved {
		return ""
	}
	if c.version == "" {
		return model.VersionSourceUnresolved
	}
	return model.VersionSourceResolved
}

type versionRequirements map[dependencyIdentity][]versionRequirement

// versionSelector owns native version selection for graph and model references.
// Catalogs are local to the supplied resolution scope and repository context.
type versionSelector struct {
	ctx      context.Context
	resolver *PomResolver
	catalogs map[pomCacheKey]versionCatalog
}

func hardVersionRequirement(version string) bool {
	version = strings.TrimSpace(version)
	return strings.HasPrefix(version, "[") || strings.HasPrefix(version, "(")
}

// chooseVersion intersects hard requirements; ordinary versions remain nearest
// definition preferences. Literal endpoints are never a catalog substitute.
func (m *versionSelector) chooseVersion(identity dependencyIdentity, requirements []versionRequirement) versionChoice {
	var constraints []*semver.Constraint
	var exact string
	for _, requirement := range requirements {
		if !hardVersionRequirement(requirement.version) {
			continue
		}
		request, err := versionaudit.ParseDeclaration(versionaudit.Declaration{Ecosystem: EcoRepo.Ecosystem, Constraint: requirement.version})
		if err != nil {
			return versionChoice{resolved: true, issue: mavenRangeInvalid}
		}
		constraint, err := semver.Maven.ParseConstraint(request.Constraint)
		if err != nil {
			return versionChoice{resolved: true, issue: mavenRangeInvalid}
		}
		constraints = append(constraints, constraint)
		if request.Exact != "" {
			exact = request.Exact
		}
	}
	if len(constraints) == 0 {
		if requirements[0].version == "" {
			return versionChoice{resolved: true, issue: mavenVersionMissing}
		}
		return versionChoice{version: requirements[0].version}
	}
	versions := []string{exact}
	if exact == "" {
		versions = m.availableVersions(identity, requirements)
		if versions == nil {
			return versionChoice{resolved: true, issue: mavenRangeCatalog}
		}
	}
	choice := versionChoice{resolved: true, issue: mavenRangeConflict}
	for _, raw := range versions {
		if !matchesRequirements(raw, constraints) {
			continue
		}
		comparison := semver.Maven.Compare(raw, choice.version)
		if choice.version == "" || comparison > 0 || comparison == 0 && raw < choice.version {
			choice.version, choice.issue = raw, ""
		}
	}
	return choice
}

func matchesRequirements(raw string, constraints []*semver.Constraint) bool {
	if versionaudit.IsConstraint(raw) || strings.ContainsAny(raw, "${}") {
		return false
	}
	version, err := semver.Maven.Parse(raw)
	if err != nil || raw == "" {
		return false
	}
	for _, constraint := range constraints {
		if !constraint.MatchVersion(version) {
			return false
		}
	}
	return true
}
