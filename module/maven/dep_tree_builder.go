package maven

import (
	"context"
	list "github.com/bahlo/generic-list-go"
	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"go.uber.org/zap"
	"strings"
)

func BuildDepTree(ctx context.Context, resolver *PomResolver, coordinate Coordinate) *Dependency {
	analyzer := &depAnalyzer{
		Context:       ctx,
		resolver:      resolver,
		logger:        logctx.Use(ctx),
		versionChosen: map[artifactKey]string{},
	}
	tree := analyzer.analyze(coordinate)
	//VersionReconciling(ctx, tree)
	return tree
}

type depAnalyzer struct {
	context.Context
	resolver *PomResolver
	logger   *zap.Logger
	// versionChosen records the first version selected by dependency mediation.
	versionChosen  map[artifactKey]string
	rootManagement *dependencyManagementMap
}

func (d *depAnalyzer) analyze(coordinate Coordinate) *Dependency {
	var logger = d.logger
	type item struct {
		Coordinate
		Children             []*item
		Exclusion            *exclusionMap
		DependencyManagement *dependencyManagementMap
		Parent               *item
		Scope                string
	}

	var _convToTree func(it *item) *Dependency
	_convToTree = func(it *item) *Dependency {
		if it == nil {
			return nil
		}
		d := &Dependency{
			Coordinate: it.Coordinate,
			Children:   []Dependency{},
			Scope:      it.Scope,
		}
		if d.Coordinate.IsBad() && !strings.ContainsAny(d.Coordinate.Version, "[(") {
			d.Coordinate.Version = ""
		}
		for _, it := range it.Children {
			if it == nil {
				continue
			}
			r := _convToTree(it)
			if r == nil {
				continue
			}
			d.Children = append(d.Children, *r)
		}
		return d
	}

	q := list.New[*item]()
	r := &item{Coordinate: coordinate}
	q.PushBack(r)

	// avoid circular dependencies
	var visited = make(map[Coordinate]struct{})
outer:
	for q.Len() > 0 {
		cur := q.Front().Value
		q.Remove(q.Front())

		// trim
		{
			if _, ok := visited[cur.Coordinate]; ok {
				continue outer
			}
			visited[cur.Coordinate] = struct{}{}
		}

		if strings.ContainsAny(cur.Version, "[(") {
			continue
		}
		pom, e := d.resolver.ResolvePom(d.Context, cur.Coordinate)
		if e != nil {
			logger.Warn("Resolve dependency failed", zap.Error(e), zap.Any("coordinate", cur.Coordinate))
			continue
		}
		isRoot := cur == r
		dm := newDependencyManagementMap(cur.DependencyManagement, pom.ListDependencyManagements())
		if isRoot {
			d.rootManagement = dm
		}
		for _, dep := range pom.ListDependencies() {
			if cur.Exclusion.Has(dep.GroupID, dep.ArtifactID) {
				continue
			}
			// A test/provided/system/optional dependency declared by a library
			// never reaches consumers of that library, so it is not part of
			// this project's dependency graph. Dropping it here is not an
			// optimisation: if it is added as a leaf it gets reported as if
			// the scanned project depended on it, which is how log4j-core's
			// own junit/mockito/wiremock ended up in every report.
			//
			// The scanned project's own declarations are kept, because they
			// really are its dependencies and `mvn dependency:tree` lists them.
			devOnly := dep.Optional == "true" ||
				dep.Scope == "test" || dep.Scope == "provided" || dep.Scope == "system"
			if !isRoot && devOnly {
				continue
			}
			depCoordinate := Coordinate{GroupId: dep.GroupID, ArtifactId: dep.ArtifactID}
			verKey := artifactKey{groupID: dep.GroupID, artifactID: dep.ArtifactID}
			if v := d.versionChosen[verKey]; v != "" {
				depCoordinate.Version = v
			} else if isRoot && dep.Version != "" {
				depCoordinate.Version = dep.Version
				d.versionChosen[verKey] = dep.Version
			} else if !isRoot && d.rootManagement != nil && d.rootManagement.GetVersionOf(dep.GroupID, dep.ArtifactID) != "" {
				depCoordinate.Version = d.rootManagement.GetVersionOf(dep.GroupID, dep.ArtifactID)
				d.versionChosen[verKey] = depCoordinate.Version
			} else if dep.Version != "" {
				depCoordinate.Version = dep.Version
				d.versionChosen[verKey] = dep.Version
			} else if v := dm.GetVersionOf(dep.GroupID, dep.ArtifactID); v != "" {
				depCoordinate.Version = v
				d.versionChosen[verKey] = v
			} else {
				logger.Warn("Resolution version failed", zap.Any("in", coordinate), zap.String("dep", dep.GroupID+":"+dep.ArtifactID))
				continue
			}
			child := &item{
				Coordinate:           depCoordinate,
				Exclusion:            newExclusionMap(cur.Exclusion, dep.Exclusions),
				DependencyManagement: dm,
				Parent:               cur,
				Scope:                dep.Scope,
			}
			cur.Children = append(cur.Children, child)
			// A dev-only edge does not propagate: Maven turns everything below
			// a test dependency into test scope as well, so there is nothing
			// to gain by walking further.
			//
			// Note the condition is an explicit scope list rather than
			// `dep.Scope != "compile"`. The latter also excluded `runtime`,
			// which does propagate — that silently dropped every transitive
			// dependency of a runtime-scoped dependency.
			if devOnly {
				continue
			}
			q.PushBack(child)
		}
	}
	return _convToTree(r)
}

type dependencyManagementMap struct {
	parent *dependencyManagementMap
	m      map[artifactKey]string
}

type artifactKey struct {
	groupID    string
	artifactID string
}

func newDependencyManagementMap(parent *dependencyManagementMap, dm []gopom.Dependency) *dependencyManagementMap {
	r := &dependencyManagementMap{
		parent: parent,
		m:      map[artifactKey]string{},
	}
	for _, it := range dm {
		r.m[artifactKey{groupID: it.GroupID, artifactID: it.ArtifactID}] = it.Version
	}
	return r
}

func (m *dependencyManagementMap) GetVersionOf(groupId string, artifactId string) string {
	if m == nil {
		return ""
	}
	if m.parent != nil {
		if v := m.parent.GetVersionOf(groupId, artifactId); v != "" {
			return v
		}
	}
	return m.m[artifactKey{groupID: groupId, artifactID: artifactId}]
}

type exclusionMap struct {
	parent    *exclusionMap
	exclusion map[artifactKey]struct{}
}

func newExclusionMap(parent *exclusionMap, exclusions []gopom.Exclusion) *exclusionMap {
	r := &exclusionMap{
		parent:    parent,
		exclusion: map[artifactKey]struct{}{},
	}
	for _, it := range exclusions {
		r.exclusion[artifactKey{groupID: it.GroupID, artifactID: it.ArtifactID}] = struct{}{}
	}
	return r
}

func (m *exclusionMap) Has(groupId string, artifactId string) bool {
	if m == nil {
		return false
	}
	if _, ok := m.exclusion[artifactKey{groupID: groupId, artifactID: artifactId}]; ok {
		return true
	}
	if m.parent != nil {
		return m.parent.Has(groupId, artifactId)
	}
	return false
}
