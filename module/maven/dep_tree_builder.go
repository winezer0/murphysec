package maven

import (
	"context"
	"fmt"
	"sort"
	"strings"

	list "github.com/bahlo/generic-list-go"
	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/scanerr"
	"go.uber.org/zap"
)

const missingPomMetadata = "Maven POM metadata unavailable: %s"

func BuildDepTree(ctx context.Context, resolver *PomResolver, coordinate Coordinate) *Dependency {
	analyzer := &depAnalyzer{
		Context:       ctx,
		resolver:      resolver,
		logger:        logctx.Use(ctx),
		versionChosen: map[string]string{},
	}
	tree := analyzer.analyze(coordinate)
	//VersionReconciling(ctx, tree)
	return tree
}

type depAnalyzer struct {
	context.Context
	resolver *PomResolver
	logger   *zap.Logger
	// chosen version shouldn't be changed again
	versionChosen map[string]string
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

	// The same POM can have different descendants under different path exclusions.
	type traversalKey struct {
		Coordinate
		exclusions string
	}
	visited := make(map[traversalKey]struct{})
outer:
	for q.Len() > 0 {
		if d.Context.Err() != nil {
			break
		}
		cur := q.Front().Value
		q.Remove(q.Front())

		// trim
		{
			key := traversalKey{Coordinate: cur.Coordinate, exclusions: cur.Exclusion.key()}
			if _, ok := visited[key]; ok {
				continue outer
			}
			visited[key] = struct{}{}
		}

		if strings.ContainsAny(cur.Version, "[(") {
			continue
		}
		pom, e := d.resolver.ResolvePom(d.Context, cur.Coordinate)
		if e != nil {
			logger.Warn("Resolve dependency failed", zap.Error(e), zap.Any("coordinate", cur.Coordinate))
			if d.Context.Err() == nil {
				scanerr.Add(d.Context, scanerr.Param{Kind: scanerr.KindInspectorFailed, Content: fmt.Sprintf(missingPomMetadata, cur.Coordinate)})
			}
			continue
		}
		isRoot := cur == r
		dm := newDependencyManagementMap(cur.DependencyManagement, pom.ListDependencyManagements())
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
			verKey := dep.GroupID + dep.ArtifactID
			if v := d.versionChosen[verKey]; v != "" {
				depCoordinate.Version = v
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
	m      map[string]string
}

func newDependencyManagementMap(parent *dependencyManagementMap, dm []gopom.Dependency) *dependencyManagementMap {
	r := &dependencyManagementMap{
		parent: parent,
		m:      map[string]string{},
	}
	for _, it := range dm {
		r.m[it.GroupID+it.ArtifactID] = it.Version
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
	return m.m[groupId+artifactId]
}

type exclusionMap struct {
	exclusion map[exclusionCoordinate]struct{}
	identity  string
}

type exclusionCoordinate struct {
	groupID    string
	artifactID string
}

const exclusionWildcard = "*"

func newExclusionMap(parent *exclusionMap, exclusions []gopom.Exclusion) *exclusionMap {
	if len(exclusions) == 0 {
		return parent
	}
	r := &exclusionMap{exclusion: map[exclusionCoordinate]struct{}{}}
	if parent != nil {
		for coordinate := range parent.exclusion {
			r.exclusion[coordinate] = struct{}{}
		}
	}
	for _, it := range exclusions {
		r.exclusion[exclusionCoordinate{groupID: it.GroupID, artifactID: it.ArtifactID}] = struct{}{}
	}
	keys := make([]string, 0, len(r.exclusion))
	for coordinate := range r.exclusion {
		keys = append(keys, fmt.Sprintf("%q:%q", coordinate.groupID, coordinate.artifactID))
	}
	sort.Strings(keys)
	r.identity = strings.Join(keys, "\n")
	return r
}

func (m *exclusionMap) key() string {
	if m == nil {
		return ""
	}
	return m.identity
}

func (m *exclusionMap) Has(groupId string, artifactId string) bool {
	if m == nil {
		return false
	}
	for _, coordinate := range []exclusionCoordinate{
		{groupID: groupId, artifactID: artifactId},
		{groupID: groupId, artifactID: exclusionWildcard},
		{groupID: exclusionWildcard, artifactID: artifactId},
		{groupID: exclusionWildcard, artifactID: exclusionWildcard},
	} {
		if _, ok := m.exclusion[coordinate]; ok {
			return true
		}
	}
	return false
}
