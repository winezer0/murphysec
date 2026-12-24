package maven

import (
	"context"
	"errors"
	"fmt"
	"github.com/winezer0/scago/inventory"
	"github.com/winezer0/scago/versionaudit/mavenversion"
	"sort"
	"strings"

	list "github.com/bahlo/generic-list-go"
	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/scanerr"
	"go.uber.org/zap"
)

const missingPomMetadata = "Maven POM metadata unavailable: %s"
const cyclicMavenDependency = "cyclic Maven dependency omitted: %s -> %s"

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
	q := list.New[*dependencyOccurrence]()
	r := &dependencyOccurrence{Coordinate: coordinate, ctx: d.Context}
	q.PushBack(r)
	selectedOccurrences := map[dependencyArtifact]*dependencyOccurrence{}
	var omitted []*dependencyOccurrence

	// The same POM can have different descendants under different path contexts.
	visited := make(map[dependencyTraversal]struct{})
	graph := dependencyCycleGuard{
		edges:      map[dependencyTraversal]map[dependencyTraversal]struct{}{},
		byArtifact: map[dependencyArtifact][]dependencyTraversal{},
	}
	var rootManagement map[dependencyIdentity]gopom.Dependency
	var rootPom *Pom
	var unpropagated []inventory.Declaration
outer:
	for q.Len() > 0 {
		if d.Context.Err() != nil {
			break
		}
		cur := q.Front().Value
		q.Remove(q.Front())
		cur.Selected = cur
		if cur != r && cur.Version != "" {
			artifact := dependencyArtifact{cur.Identity, cur.Version}
			if winner := selectedOccurrences[artifact]; winner != nil {
				cur.Selected = winner
				continue
			}
			// A hard requirement can reject a nearer literal version. Its
			// rewritten reference cannot supply the winner's path context.
			if cur.RequirementVersion != cur.Version && !mavenversion.IsHardRequirement(cur.RequirementVersion) {
				omitted = append(omitted, cur)
				continue
			}
			selectedOccurrences[artifact] = cur
		}

		// trim
		{
			key := traversalOf(cur.ctx, cur.Coordinate, cur.Identity, cur.Exclusion, cur.Scope)
			if _, ok := visited[key]; ok {
				continue outer
			}
			visited[key] = struct{}{}
		}

		isRoot := cur == r
		pom, warnings := d.resolveNodeModel(cur.ctx, cur.Coordinate, isRoot)
		for _, warning := range warnings {
			cur.Diagnostics = append(cur.Diagnostics, warning.Diagnostic())
			warning.Attached = !isRoot
			scanerr.Add(d.Context, warning)
		}
		if pom == nil {
			continue
		}
		if isRoot {
			rootPom = pom
			rootManagement = projectManagement(pom)
			r.Identity = identityOf(gopom.Dependency{GroupID: pom.GroupId, ArtifactID: pom.ArtifactId, Type: pom.project.Packaging})
			selectedOccurrences[dependencyArtifact{r.Identity, r.Version}] = r
		}
		for _, dep := range pom.ListDependencies() {
			identity := identityOf(dep)
			declaredScope := dep.Scope
			if !isRoot && !transitiveDependencyEligible(dep) {
				if dep.Optional == optionalTrue {
					unpropagated = append(unpropagated, optionalDeclaration(pom, cur, dep))
				}
				continue
			}
			declaration := pom.dependencyDeclaration(dep)
			var versionEvidence []inventory.Reference
			if pom.appliedManagement[identity] {
				versionEvidence = append(versionEvidence, pom.managementEvidence(identity)...)
			}
			// Only the scanned project's effective management controls its
			// transitive graph. Library management is already applied by its POM
			// resolver and must not leak into unrelated descendant libraries.
			if !isRoot {
				if managed := rootManagement[identity]; managed.Version != "" && managed.Version != dep.Version {
					versionEvidence = append(versionEvidence, rootPom.managementEvidence(identity)...)
				}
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
			declaredVersion, versionSource := declaration.Version, choice.source()
			if inferred := pom.inferredVersions[identity]; versionSource == "" && inferred != "" && inferred == dep.Version {
				declaredVersion, versionSource = "", model.VersionSourceResolved
			}
			depCoordinate.Version = choice.version
			// Classified artifacts share their GAV descriptor with the base
			// artifact. A descriptor's reference to this exact variant is
			// already satisfied by the current node, not missing graph coverage.
			if !isRoot && identity.classifier != "" && !strings.Contains(identity.classifier, "${") && identity == cur.Identity && cur.Version != "" && depCoordinate.Version == cur.Version {
				continue
			}
			child := &dependencyOccurrence{
				Evidence:           append([]inventory.Reference(nil), declaration.Evidence...),
				VersionEvidence:    versionEvidence,
				Coordinate:         depCoordinate,
				Exclusion:          newExclusionMap(cur.Exclusion, dep.Exclusions),
				Parent:             cur,
				Scope:              scope,
				ManagedScope:       dep.Scope,
				Identity:           identity,
				DeclaredScope:      declaredScope,
				Optional:           dep.Optional == optionalTrue,
				DeclaredVersion:    declaredVersion,
				RequirementVersion: dep.Version,
				VersionSource:      versionSource,
				ctx:                childCtx,
			}
			if dep.Version == "" || strings.Contains(dep.Version, "${") {
				warning := scanerr.Param{Kind: scanerr.KindMavenVersionResolution, Content: fmt.Sprintf(mavenVersionDiagnostic, choice.issue, identity.group, identity.artifact, identity.typ, identity.classifier), Attached: true}
				child.Diagnostics = append(child.Diagnostics, warning.Diagnostic())
				scanerr.Add(d.Context, warning)
			}
			for _, excluded := range dep.Exclusions {
				child.DeclaredExclusions = append(child.DeclaredExclusions, excluded.GroupID+":"+excluded.ArtifactID)
			}
			from := traversalOf(cur.ctx, cur.Coordinate, cur.Identity, cur.Exclusion, cur.Scope)
			to := traversalOf(child.ctx, child.Coordinate, child.Identity, child.Exclusion, child.Scope)
			if !graph.connect(from, to) {
				scanerr.Add(d.Context, scanerr.Param{Kind: scanerr.KindMavenDependencyCycle, Content: fmt.Sprintf(cyclicMavenDependency, from.artifact(), to.artifact())})
				continue
			}
			cur.Children = append(cur.Children, child)
			// System artifacts are local files, not repository POM graphs.
			// Other own declarations retain their scoped descendants so CLI
			// and SDK can apply the same explicit test-dependency filter.
			if scope == scopeSystem {
				child.Selected = child
				selectedOccurrences[dependencyArtifact{child.Identity, child.Version}] = child
				continue
			}
			q.PushBack(child)
		}
	}
	for _, occurrence := range omitted {
		if winner := selectedOccurrences[dependencyArtifact{occurrence.Identity, occurrence.Version}]; winner != nil {
			occurrence.Selected = winner
		}
	}
	result := effectiveDependencyTree(r)
	result.UnpropagatedDeclarations = inventory.NormalizeStandaloneDeclarations(unpropagated)
	return result
}

func (d *depAnalyzer) resolveNodeModel(ctx context.Context, coordinate Coordinate, isRoot bool) (*Pom, []scanerr.Param) {
	if isRoot && d.mediation.project != nil {
		return d.mediation.project, d.mediation.project.diagnostics
	}
	if coordinate.Version == "" || mavenversion.IsHardRequirement(coordinate.Version) {
		return nil, nil
	}
	// The model owns diagnostics even on cache hits. Replaying onto the final
	// selected occurrence avoids attributing warnings from superseded graphs.
	modelContext := scanerr.WithCtx(ctx)
	pom, err := d.resolver.ResolvePom(modelContext, coordinate)
	if err == nil {
		return pom, pom.diagnostics
	}
	d.logger.Warn("Resolve dependency failed", zap.Error(err), zap.Any("coordinate", coordinate))
	if d.Context.Err() == nil {
		warning := metadataWarning(coordinate, err)
		return nil, append(scanerr.GetAll(modelContext), warning)
	}
	return nil, nil
}

func metadataWarning(coordinate Coordinate, err error) scanerr.Param {
	code := inventory.MetadataFailureCode(err)
	if errors.Is(err, ErrArtifactNotFound) || errors.Is(err, ErrRemoteNoResource) {
		code = inventory.MetadataNotFound
	} else if errors.Is(err, ErrParsePomFailed) {
		code = inventory.MetadataInvalid
	}
	return scanerr.Param{Kind: scanerr.KindInspectorFailed, Code: code, POM: coordinate.String(), Content: fmt.Sprintf(missingPomMetadata, coordinate)}
}

func (d *depAnalyzer) selectDependency(identity dependencyIdentity, requirement versionRequirement) versionChoice {
	// An incomplete model is evidence about this occurrence, not a version
	// preference capable of suppressing concrete declarations on other paths.
	if requirement.version == "" || strings.Contains(requirement.version, "${") {
		return versionChoice{resolved: true, issue: mavenVersionMissing}
	}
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

// dependencyArtifact distinguishes Maven artifacts including platform variants.
type dependencyArtifact struct {
	identity dependencyIdentity
	version  string
}

func (a dependencyArtifact) String() string {
	return fmt.Sprintf("%s:%s:%s:%s:%s", a.identity.group, a.identity.artifact, a.identity.typ, a.identity.classifier, a.version)
}

type dependencyCycleGuard struct {
	edges      map[dependencyTraversal]map[dependencyTraversal]struct{}
	byArtifact map[dependencyArtifact][]dependencyTraversal
}

// dependencyTraversal preserves the path conditions used by expansion. Joining
// these states by artifact alone would let an excluded test path suppress a
// valid production dependency.
type dependencyTraversal struct {
	Coordinate
	identity     dependencyIdentity
	exclusions   string
	scope        string
	repositories [32]byte
}

func traversalOf(ctx context.Context, coordinate Coordinate, identity dependencyIdentity, exclusions *exclusionMap, scope string) dependencyTraversal {
	return dependencyTraversal{Coordinate: coordinate, identity: identity, exclusions: exclusions.key(), scope: scope, repositories: cacheKey(ctx, coordinate).repositories}
}

func (s dependencyTraversal) artifact() dependencyArtifact {
	return dependencyArtifact{s.identity, s.Version}
}

func (g *dependencyCycleGuard) connect(from, to dependencyTraversal) bool {
	// An unresolved declaration is a retained leaf, not evidence of a cycle.
	if from.Version == "" || to.Version == "" {
		return true
	}
	if _, exists := g.edges[from][to]; exists {
		return true
	}
	g.register(from)
	// Reject an artifact ancestor across contexts, but require an actual
	// path to this parent. Unrelated scope/exclusion paths are not cycles.
	for _, candidate := range g.byArtifact[to.artifact()] {
		if g.reaches(candidate, from) {
			return false
		}
	}
	g.register(to)
	g.edges[from][to] = struct{}{}
	return true
}

func (g *dependencyCycleGuard) register(node dependencyTraversal) {
	if _, exists := g.edges[node]; exists {
		return
	}
	g.edges[node] = map[dependencyTraversal]struct{}{}
	artifact := node.artifact()
	g.byArtifact[artifact] = append(g.byArtifact[artifact], node)
}

func (g *dependencyCycleGuard) reaches(from, target dependencyTraversal) bool {
	queue := []dependencyTraversal{from}
	seen := map[dependencyTraversal]bool{}
	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]
		if node == target {
			return true
		}
		if seen[node] {
			continue
		}
		seen[node] = true
		for child := range g.edges[node] {
			queue = append(queue, child)
		}
	}
	return false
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
