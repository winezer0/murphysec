package maven

import (
	"context"
	"fmt"
	"github.com/winezer0/scago/versionaudit"
)

func (r *PomResolver) selectModelCoordinate(ctx context.Context, coordinate Coordinate) (Coordinate, error) {
	if err := ctx.Err(); err != nil {
		return Coordinate{}, err
	}
	if !versionaudit.IsMavenHardRequirement(coordinate.Version) {
		return coordinate, nil
	}
	selector := versionSelector{ctx: ctx, resolver: r, catalogs: r.modelCatalogs}
	identity := dependencyIdentity{group: coordinate.GroupId, artifact: coordinate.ArtifactId, typ: "pom"}
	choice := selector.chooseVersion(identity, []versionRequirement{{version: coordinate.Version, ctx: ctx}})
	if err := ctx.Err(); err != nil {
		return Coordinate{}, err
	}
	if choice.issue != "" {
		return Coordinate{}, fmt.Errorf("%s: %s", choice.issue, coordinate)
	}
	coordinate.Version = choice.version
	return coordinate, nil
}

// A relative parent must match GAV (or the declared range), not just artifactId.
func modelMatchesReference(actual, requested Coordinate) bool {
	if !actual.Complete() || actual.Name() != requested.Name() {
		return false
	}
	if !versionaudit.IsMavenHardRequirement(requested.Version) {
		return actual.Version == requested.Version
	}
	constraint, err := versionaudit.ParseMavenConstraints([]string{requested.Version})
	return err == nil && constraint.Matches(actual.Version)
}
