package maven

import (
	"context"
	"fmt"
	"sort"
	"strings"

	list "github.com/bahlo/generic-list-go"
	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/scanerr"
	"go.uber.org/zap"
)

const missingPomMetadata = "Maven POM metadata unavailable: %s"

func BuildDepTree(ctx context.Context, resolver *PomResolver, coordinate Coordinate) *Dependency {
	if ctx == nil {
		ctx = context.Background()
	}
	mediation := &dependencyMediation{versionSelector: &versionSelector{ctx: ctx, resolver: resolver, catalogs: map[pomCacheKey]versionCatalog{}}}
	return mediation.resolve(coordinate)
}

type depAnalyzer struct {
	context.Context
	resolver      *PomResolver
	logger        *zap.Logger
	mediation     *dependencyMediation
	selected      map[dependencyIdentity]versionChoice
	versionChosen map[dependencyIdentity]versionChoice
	requirements  versionRequirements
}

func (d *depAnalyzer) analyze(coordinate Coordinate) *Dependency {
	type item struct {
		Coordinate
		Children        []*item
		Exclusion       *exclusionMap
		Parent          *item
		Scope           string
		Identity        dependencyIdentity
		DeclaredScope   string
		Optional        bool
		DeclaredVersion string
		VersionSource   string
		ctx             context.Context
	}

	var _convToTree func(it *item) *Dependency
	_convToTree = func(it *item) *Dependency {
		if it == nil {
			return nil
		}
		d := &Dependency{
			Coordinate:      it.Coordinate,
			Children:        []Dependency{},
			Scope:           it.Scope,
			Type:            it.Identity.typ,
			Classifier:      it.Identity.classifier,
			DeclaredScope:   it.DeclaredScope,
			Optional:        it.Optional,
			DeclaredVersion: it.DeclaredVersion,
			VersionSource:   it.VersionSource,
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
	r := &item{Coordinate: coordinate, ctx: d.Context}
	q.PushBack(r)

	// The same POM can have different descendants under different path exclusions.
	type traversalKey struct {
		Coordinate
		identity     dependencyIdentity
		exclusions   string
		scope        string
		repositories [32]byte
	}
	visited := make(map[traversalKey]struct{})
	var rootManagement map[dependencyIdentity]gopom.Dependency
outer:
	for q.Len() > 0 {
		if d.Context.Err() != nil {
			break
		}
		cur := q.Front().Value
		q.Remove(q.Front())

		// trim
		{
			key := traversalKey{Coordinate: cur.Coordinate, identity: cur.Identity, exclusions: cur.Exclusion.key(), scope: cur.Scope, repositories: cacheKey(cur.ctx, cur.Coordinate).repositories}
			if _, ok := visited[key]; ok {
				continue outer
			}
			visited[key] = struct{}{}
		}

		isRoot := cur == r
		pom := d.resolveNodeModel(cur.ctx, cur.Coordinate, isRoot)
		if pom == nil {
			continue
		}
		if isRoot {
			rootManagement = projectManagement(pom)
		}
		for _, dep := range pom.ListDependencies() {
			identity := identityOf(dep)
			declaredScope := dep.Scope
			// Only the scanned project's effective management controls its
			// transitive graph. Library management is already applied by its POM
			// resolver and must not leak into unrelated descendant libraries.
			if !isRoot {
				dep = manageTransitiveDependency(dep, rootManagement[identity])
			}
			if cur.Exclusion.Has(dep.GroupID, dep.ArtifactID) {
				continue
			}
			scope, included := dependencyScope(cur.Scope, dep, isRoot)
			if !included {
				continue
			}
			depCoordinate := Coordinate{GroupId: dep.GroupID, ArtifactId: dep.ArtifactID}
			verKey := identity
			childCtx := withRepositories(cur.ctx, pom.repositories)
			requirement := versionRequirement{version: dep.Version, ctx: childCtx}
			choice := d.selectDependency(verKey, requirement)
			declaredVersion, versionSource := dep.Version, choice.source()
			if inferred := pom.inferredVersions[identity]; versionSource == "" && inferred != "" && inferred == dep.Version {
				declaredVersion, versionSource = "", model.VersionSourceResolved
			}
			depCoordinate.Version = choice.version
			child := &item{
				Coordinate:      depCoordinate,
				Exclusion:       newExclusionMap(cur.Exclusion, dep.Exclusions),
				Parent:          cur,
				Scope:           scope,
				Identity:        identity,
				DeclaredScope:   declaredScope,
				Optional:        dep.Optional == optionalTrue,
				DeclaredVersion: declaredVersion,
				VersionSource:   versionSource,
				ctx:             childCtx,
			}
			cur.Children = append(cur.Children, child)
			// System artifacts are local files, not repository POM graphs.
			// Other own declarations retain their scoped descendants so CLI
			// and SDK can apply the same explicit test-dependency filter.
			if scope == scopeSystem {
				continue
			}
			q.PushBack(child)
		}
	}
	return _convToTree(r)
}

func (d *depAnalyzer) resolveNodeModel(ctx context.Context, coordinate Coordinate, isRoot bool) *Pom {
	if isRoot && d.mediation.project != nil {
		return d.mediation.project
	}
	if coordinate.Version == "" || hardVersionRequirement(coordinate.Version) {
		return nil
	}
	pom, err := d.resolver.ResolvePom(ctx, coordinate)
	if err == nil {
		return pom
	}
	d.logger.Warn("Resolve dependency failed", zap.Error(err), zap.Any("coordinate", coordinate))
	if d.Context.Err() == nil {
		scanerr.Add(d.Context, scanerr.Param{Kind: scanerr.KindInspectorFailed, Content: fmt.Sprintf(missingPomMetadata, coordinate)})
	}
	return nil
}

func (d *depAnalyzer) selectDependency(identity dependencyIdentity, requirement versionRequirement) versionChoice {
	d.requirements[identity] = append(d.requirements[identity], requirement)
	if choice, ok := d.versionChosen[identity]; ok {
		return choice
	}
	choice, ok := d.selected[identity]
	if !ok {
		choice = d.mediation.chooseVersion(identity, []versionRequirement{requirement})
	}
	d.versionChosen[identity] = choice
	return choice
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
