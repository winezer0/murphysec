package maven

import (
	"context"
	"fmt"

	"github.com/winezer0/murphysec/v3/scanerr"
)

const mavenReactorAmbiguous = "Maven reactor source is ambiguous for %s; missing dependency versions remain unresolved"

type reactorModel struct {
	source *UnresolvedPom
	model  *Pom
}

// registerSourceProjects never lets source order select a duplicate GAV.
func (r *PomResolver) registerSourceProjects(ctx context.Context, poms []*UnresolvedPom) {
	byCoordinate := map[Coordinate][]*UnresolvedPom{}
	for _, source := range poms {
		byCoordinate[source.Coordinate()] = append(byCoordinate[source.Coordinate()], source)
	}
	for coordinate, sources := range byCoordinate {
		if len(sources) == 1 {
			r.addPom(sources[0])
			continue
		}
		scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenModelUnsupported, Content: fmt.Sprintf(mavenReactorAmbiguous, coordinate)})
	}
}

// inferReactorVersions completes source declarations before effective management
// is merged. Only discovered, unambiguous source models supply missing versions;
// a registry endpoint or the scanned root's version is never a substitute.
func (r *PomResolver) inferReactorVersions(ctx context.Context, poms []*UnresolvedPom) {
	if semantics, _ := ctx.Value(mavenSemanticsKey{}).(mavenSemantics); semantics != mavenSemantics4 {
		return
	}
	index := map[string][]reactorModel{}
	var models []reactorModel
	for _, source := range poms {
		if ctx.Err() != nil {
			return
		}
		resolution := newResolveContext(ctx)
		resolution.resolver = r
		entry := reactorModel{source, resolution.resolveRawModel(ctx, source)}
		models = append(models, entry)
		index[entry.model.Coordinate.Name()] = append(index[entry.model.Coordinate.Name()], entry)
	}
	for name, entries := range index {
		if len(entries) != 1 {
			scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenModelUnsupported, Content: fmt.Sprintf(mavenReactorAmbiguous, name)})
			for _, entry := range entries {
				delete(r.fetcher.projects, entry.source.Coordinate())
			}
			continue
		}
		entry := entries[0]
		if entry.model.Coordinate.Complete() {
			r.fetcher.projects[entry.model.Coordinate] = entry.source
		}
	}
	for _, entry := range models {
		if !isMaven41Model(entry.source.Project) {
			continue
		}
		entry.source.inferredVersions = map[dependencyIdentity]string{}
		for i, dep := range entry.source.Project.Dependencies {
			if dep.Version != "" {
				continue
			}
			resolved := entry.model.resolveDependencyProperty(dep)
			candidates := index[Coordinate{GroupId: resolved.GroupID, ArtifactId: resolved.ArtifactID}.Name()]
			if len(candidates) != 1 || !candidates[0].model.Coordinate.Complete() {
				continue
			}
			version := candidates[0].source.versionExpression
			if version == "" {
				version = candidates[0].source.Project.Parent.Version
			}
			version = entry.model.properties.Resolve(version)
			if !(Coordinate{GroupId: resolved.GroupID, ArtifactId: resolved.ArtifactID, Version: version}).Complete() {
				continue
			}
			entry.source.Project.Dependencies[i].Version = version
			entry.source.inferredVersions[identityOf(dep)] = version
		}
	}
}
