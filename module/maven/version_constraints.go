package maven

import (
	"context"

	"deps.dev/util/semver"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/scago/versionaudit/mavenversion"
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

// chooseVersion intersects hard requirements; ordinary versions remain nearest
// definition preferences. Literal endpoints are never a catalog substitute.
func (m *versionSelector) chooseVersion(identity dependencyIdentity, requirements []versionRequirement) versionChoice {
	var raw []string
	var hard bool
	for _, requirement := range requirements {
		raw = append(raw, requirement.version)
		hard = hard || mavenversion.IsHardRequirement(requirement.version)
	}
	constraints, err := mavenversion.ParseConstraints(raw)
	if err != nil {
		return versionChoice{resolved: true, issue: mavenRangeInvalid}
	}
	exact := constraints.Pin
	if !hard {
		if requirements[0].version == "" {
			return versionChoice{resolved: true, issue: mavenVersionMissing}
		}
		return versionChoice{version: requirements[0].version}
	}
	if preferred := constraints.Preferred(raw); preferred != "" {
		return versionChoice{version: preferred, resolved: true}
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
		if !constraints.Matches(raw) {
			continue
		}
		comparison := semver.Maven.Compare(raw, choice.version)
		if choice.version == "" || comparison > 0 || comparison == 0 && raw < choice.version {
			choice.version, choice.issue = raw, ""
		}
	}
	return choice
}
