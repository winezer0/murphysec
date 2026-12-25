package inspector

import (
	"context"
	"strings"

	"github.com/winezer0/murphysec/v3/infra/networkpolicy"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/scago/versionaudit"
)

// AuditCandidates explicitly projects declarations outside dependency discovery.
// Returned items are independent of input slices. Catalog failures are returned
// to the audit caller and never alter the ordinary scan's dependency facts.
func AuditCandidates(ctx context.Context, deps []model.DependencyItem) ([]model.DependencyItem, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	settings, err := (versionaudit.Settings{}).Environment("murphysec")
	if err != nil {
		return nil, err
	}
	settings.Offline = settings.Offline || networkpolicy.Offline(ctx)
	directory, err := settings.Directory(nil)
	if err != nil {
		return nil, err
	}
	result := expandDependencies(ctx, deps, directory, 0)
	return result, ctx.Err()
}

// expandDependencies expands candidate leaves while preserving verified dependency trees.
func expandDependencies(ctx context.Context, deps []model.DependencyItem, directory versionaudit.Directory, depth int) []model.DependencyItem {
	if depth > 256 {
		scanerr.Add(ctx, scanerr.Param{Kind: "version_audit_graph_limit", Content: "dependency graph exceeds endpoint expansion depth limit"})
		return nil
	}
	if ctx.Err() != nil {
		return nil
	}
	var result []model.DependencyItem
	for _, dep := range deps {
		mavenEvidence := strings.EqualFold(dep.Ecosystem, "maven") && (dep.VersionSource == model.VersionSourceResolved || dep.VersionSource == model.VersionSourceUnresolved)
		if mavenEvidence || (dep.CompVersion != "" && !versionaudit.IsConstraint(dep.CompVersion)) {
			if dep.VersionSource == "" && dep.CompVersion != "" {
				dep.VersionSource = string(versionaudit.Actual)
			}
			dep.Dependencies = expandDependencies(ctx, dep.Dependencies, directory, depth+1)
			result = append(result, dep)
			continue
		}
		declaration := dep.DeclaredVersion
		if declaration == "" && versionaudit.IsConstraint(dep.CompVersion) {
			declaration = dep.CompVersion
		}
		if declaration == "" {
			if dep.VersionSource == "" {
				dep.VersionSource = string(versionaudit.Actual)
				if dep.CompVersion == "" {
					dep.VersionSource = model.VersionSourceUnresolved
				}
			}
			dep.Dependencies = expandDependencies(ctx, dep.Dependencies, directory, depth+1)
			result = append(result, dep)
			continue
		}
		candidates, err := versionaudit.ResolveDeclaration(ctx, versionaudit.Declaration{Ecosystem: dep.Ecosystem, Name: dep.CompName, Constraint: declaration}, directory)
		if err != nil || len(candidates.Candidates) == 0 {
			dep.CompVersion, dep.VersionSource = "", model.VersionSourceUnresolved
			dep.Dependencies = nil
			result = append(result, dep)
			scanerr.Add(ctx, scanerr.Param{Kind: "version_audit_unresolved", Content: "version audit unresolved for " + dep.CompName})
			continue
		}
		for _, candidate := range candidates.Candidates {
			item := dep
			item.CompVersion, item.VersionSource = candidate.Version, string(candidate.Source)
			if candidate.Source == versionaudit.DeclaredExact {
				item.Dependencies = expandDependencies(ctx, dep.Dependencies, directory, depth+1)
			} else {
				item.Dependencies = nil
			}
			result = append(result, item)
		}
	}
	return result
}
