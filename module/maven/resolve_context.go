package maven

import (
	"context"
	"fmt"
	"github.com/winezer0/scago/inventory"
	"github.com/winezer0/scago/versionaudit/mavenversion"

	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/utils"
	"go.uber.org/zap"
)

type pomBuilder struct {
	coordinate       Coordinate
	parentCoordinate *Coordinate
	properties       *properties
	deps             *pomDependencySet
	depms            *pomDependencySet
	pom              *UnresolvedPom
	repositories     []gopom.Repository
	inferredVersions map[dependencyIdentity]string
	declarations     map[dependencyIdentity]inventory.Declaration
}

func newPomBuilder() *pomBuilder {
	return &pomBuilder{
		properties:       newProperties(),
		deps:             newPomDependencySet(),
		depms:            newPomDependencySet(),
		inferredVersions: map[dependencyIdentity]string{},
	}
}

// listDependencyManagements 返回已解析属性的依赖管理列表
func (p *pomBuilder) listDependencyManagements() []gopom.Dependency {
	var rs []gopom.Dependency
	for _, dep := range p.depms.listAll() {
		d := gopom.Dependency{
			GroupID:    p.properties.Resolve(dep.GroupID),
			ArtifactID: p.properties.Resolve(dep.ArtifactID),
			Version:    p.properties.Resolve(dep.Version),
			Type:       p.properties.Resolve(dep.Type),
			Classifier: p.properties.Resolve(dep.Classifier),
			Scope:      p.properties.Resolve(dep.Scope),
			SystemPath: p.properties.Resolve(dep.SystemPath),
			Exclusions: dep.Exclusions,
			Optional:   dep.Optional,
		}
		rs = append(rs, d)
	}
	return rs
}

func (p *pomBuilder) build() *Pom {
	return &Pom{
		dir:              "",
		project:          p.pom.Project,
		depSet:           p.deps,
		depmSet:          p.depms,
		Coordinate:       p.coordinate,
		properties:       p.properties,
		repositories:     p.repositories,
		inferredVersions: p.resolvedInferredVersions(),
		declarations:     p.declarations,
	}
}

func (p *pomBuilder) mergeSourceDependencies(deps []gopom.Dependency, inferred map[dependencyIdentity]string) {
	p.deps.mergeAll(deps, true, false)
	for _, dep := range deps {
		identity := identityOf(dep)
		if version := inferred[identity]; version != "" && dep.Version == version {
			p.inferredVersions[identity] = version
			continue
		}
		if dep.Version != "" {
			delete(p.inferredVersions, identity)
		}
	}
}

func (p *pomBuilder) resolvedInferredVersions() map[dependencyIdentity]string {
	resolved := map[dependencyIdentity]string{}
	for identity, version := range p.inferredVersions {
		key := dependencyIdentity{p.properties.Resolve(identity.group), p.properties.Resolve(identity.artifact), p.properties.Resolve(identity.typ), p.properties.Resolve(identity.classifier)}
		resolved[key] = version
	}
	return resolved
}

type resolveContext struct {
	logger   *zap.Logger
	visited  map[Coordinate]struct{}
	resolver *PomResolver
}

func newResolveContext(ctx context.Context) *resolveContext {
	return &resolveContext{
		logger:  logctx.Use(ctx),
		visited: map[Coordinate]struct{}{},
	}
}

func (r *resolveContext) visitEnter(coordinate Coordinate) bool {
	if _, ok := r.visited[coordinate]; ok {
		return true
	}
	r.visited[coordinate] = struct{}{}
	return false
}
func (r *resolveContext) visitExit(coordinate Coordinate) {
	delete(r.visited, coordinate)
}

func (r *resolveContext) _resolve(ctx context.Context, coordinate Coordinate) (*Pom, error) {
	var err error
	coordinate, err = r.resolver.selectModelCoordinate(ctx, coordinate)
	if err != nil {
		return nil, err
	}
	if r.visitEnter(coordinate) {
		return nil, ErrPomCircularDependent.Detailed(coordinate.String())
	}
	defer r.visitExit(coordinate)
	rawPom, e := r.resolver.fetchPom(ctx, coordinate)
	if e != nil {
		return nil, e
	}
	return r.resolveRawModel(ctx, rawPom), nil
}

// resolveRawModel evaluates a source model without treating its identity as a
// repository reference. Invalid project versions do not prevent dependency audit.
func (r *resolveContext) resolveRawModel(ctx context.Context, rawPom *UnresolvedPom) *Pom {
	parentContext := ctx
	ctx = scanerr.WithCtx(ctx)
	builder := newPomBuilder()
	builder.pom = rawPom
	builder.parentCoordinate = rawPom.ParentCoordinate()
	r.resolveInheritance(ctx, builder)
	_ = r.resolveCoordinate(builder)
	builder.declarations = map[dependencyIdentity]inventory.Declaration{}
	for _, dep := range builder.deps.listAll() {
		identity := identityOf((Pom{properties: builder.properties}).resolveDependencyProperty(dep))
		source := builder.deps.sources[identityOf(dep)]
		builder.declarations[identity] = inventory.Declaration{Version: dep.Version, Evidence: []inventory.Reference{mavenDeclarationReference(source)}}
	}
	ctx = withRepositories(ctx, builder.repositories)
	// Resolve identity properties before matching management to declarations.
	builder.deps.mergeProperty(builder.properties)
	builder.depms.mergeProperty(builder.properties)
	// resolve & merge dependencyManagement.type==import
	r.resolveDependencyManagementImport(ctx, builder)
	// Track actual version injection after interpolation. A raw property
	// expression differing from its effective value does not imply management.
	appliedManagement := map[dependencyIdentity]bool{}
	for _, dep := range builder.deps.listAll() {
		identity := identityOf(dep)
		if managed, exists := builder.depms.m.Get(identity); exists && dep.Version == "" && managed.Version != "" {
			appliedManagement[identity] = true
		}
	}
	// merge dependencyManagement into dependencies
	builder.deps.mergeAll(builder.depms.listAll(), false, true)
	pom := builder.build()
	pom.appliedManagement = appliedManagement
	pom.diagnostics = scanerr.GetAll(ctx)
	for _, warning := range pom.diagnostics {
		warning.Attached = true
		scanerr.Add(parentContext, warning)
	}
	return pom
}

func (r *resolveContext) resolveDependencyManagementImport(ctx context.Context, builder *pomBuilder) {
	for _, dependency := range builder.listDependencyManagements() {
		if dependency.Scope != "import" {
			continue
		}
		coordinate := Coordinate{dependency.GroupID, dependency.ArtifactID, dependency.Version}
		np, e := r._resolve(ctx, coordinate)
		if e != nil {
			if ctx.Err() == nil {
				scanerr.Add(ctx, metadataWarning(coordinate, e))
			}
			continue
		}
		builder.depms.importManagement(np)
	}
}

func (r *resolveContext) resolveInheritance(ctx context.Context, builder *pomBuilder) {
	incomingRepositories := contextRepositories(ctx)
	logger := r.logger
	coordinate := builder.parentCoordinate
	var visitedParents = make(map[Coordinate]struct{})
	var poms []*UnresolvedPom
	poms = append(poms, builder.pom)
	// from tracks the pom whose <parent> block describes the next coordinate,
	// so the relativePath next to that pom can be tried before going to a
	// repository.
	var from = builder.pom
	ctx = withRepositories(ctx, declaredRepositories(ctx, from, builder.properties))
	for coordinate != nil {
		if _, ok := visitedParents[*coordinate]; ok {
			scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenModelUnsupported, Content: fmt.Sprintf(mavenParentInferenceFailed, from.Path, mavenParentInferenceCycle)})
			break
		}
		visitedParents[*coordinate] = struct{}{}
		parent, e := r.fetchParent(ctx, *coordinate, from)
		if e != nil {
			logger.Warn("Fetch parent failed", zap.Any("coordinate", *coordinate), zap.Error(e))
			if ctx.Err() == nil {
				scanerr.Add(ctx, metadataWarning(*coordinate, e))
			}
			break
		}
		poms = append(poms, parent)
		if from == builder.pom {
			selected := localSourceCoordinate(ctx, parent)
			builder.parentCoordinate = &selected
		}
		from = parent
		ctx = withRepositories(ctx, declaredRepositories(ctx, parent, builder.properties))
		coordinate = parent.ParentCoordinate()
	}

	utils.Reverse(poms)
	for _, pom := range poms {
		project := pom.Project
		source := pom.Path
		if source == "" {
			source = pom.evidencePath
		}
		if source == "" {
			source = pom.Coordinate().String()
		}

		// merge property
		builder.properties.PutMap(project.Properties.Entries)
		profiles := activeMavenProfiles(ctx, project, pom.Path)
		for _, profile := range profiles {
			builder.properties.PutMap(profile.Properties.Entries)
		}

		// merge dependency management
		builder.depms.mergeManagement(project.DependencyManagement.Dependencies, source)
		for _, profile := range profiles {
			builder.depms.mergeManagement(profile.DependencyManagement.Dependencies, source)
		}

		// merge dependencies
		builder.mergeSourceDependencies(project.Dependencies, pom.inferredVersions)
		builder.recordDependencySources(project.Dependencies, source)
		for _, profile := range profiles {
			builder.mergeSourceDependencies(profile.Dependencies, nil)
			builder.recordDependencySources(profile.Dependencies, source)
		}
	}

	// Active settings properties override POM properties; CLI -D takes precedence.
	builder.properties.PutMap(mavenProfileProperties(ctx, mavenProfileArgs(ctx)))
	// merge ${project.parent.*}
	if c := builder.parentCoordinate; c != nil {
		builder.properties.PutIfAbsent("project.parent.version", c.Version)
		builder.properties.PutIfAbsent("project.parent.artifactId", c.ArtifactId)
		builder.properties.PutIfAbsent("project.parent.groupId", c.GroupId)
	}
	// Re-evaluate URLs with the effective inherited properties. Build the list
	// child-first, independently of the ancestor-first property merge above.
	for i := len(poms) - 1; i >= 0; i-- {
		builder.repositories = mergeRepositories(builder.repositories, declaredRepositories(ctx, poms[i], builder.properties))
	}
	builder.repositories = mergeRepositories(incomingRepositories, builder.repositories)
	// The requesting project's complete repository list (including the
	// default repository) precedes repositories introduced by dependencies.
	builder.repositories = mergeRepositories(builder.repositories, r.resolver.fetcher.defaultRepositories())
}

func (r *resolveContext) resolveCoordinate(builder *pomBuilder) error {
	pf := builder.pom.Project
	g := pf.GroupID
	if g == "" && builder.parentCoordinate != nil {
		g = builder.parentCoordinate.GroupId
	}
	a := pf.ArtifactID
	if a == "" {
		a = pf.Parent.ArtifactID
	}
	v := pf.Version
	if v == "" && builder.parentCoordinate != nil {
		v = builder.parentCoordinate.Version
	}
	// A range parent may supply management, but its selected version cannot
	// manufacture a valid version for a project that inherits the range.
	if mavenversion.IsHardRequirement(builder.properties.Resolve(builder.pom.Coordinate().Version)) {
		v = ""
	}
	coordinate := Coordinate{
		GroupId:    builder.properties.Resolve(g),
		ArtifactId: builder.properties.Resolve(a),
		Version:    builder.properties.Resolve(v),
	}
	builder.coordinate = coordinate
	// merge ${project.*} ${${project.artifactId.*}}
	builder.properties.PutIfAbsent("project.version", coordinate.Version)
	builder.properties.PutIfAbsent("project.artifactId", coordinate.ArtifactId)
	builder.properties.PutIfAbsent("project.groupId", coordinate.GroupId)
	builder.properties.PutIfAbsent(fmt.Sprintf("%s.groupId", coordinate.ArtifactId), coordinate.GroupId)
	builder.properties.PutIfAbsent(fmt.Sprintf("%s.version", coordinate.ArtifactId), coordinate.Version)
	return nil
}

type resolvedPomCache struct {
	m  map[pomCacheKey]*Pom
	em map[pomCacheKey]error
}

func newResolvedPomCache() *resolvedPomCache {
	return &resolvedPomCache{
		m:  map[pomCacheKey]*Pom{},
		em: map[pomCacheKey]error{},
	}
}

func (r *resolvedPomCache) storeErr(coordinate pomCacheKey, err error) {
	r.em[coordinate] = err
}

func (r *resolvedPomCache) storePom(coordinate pomCacheKey, pom *Pom) {
	r.m[coordinate] = pom
}

func (r *resolvedPomCache) get(coordinate pomCacheKey) (*Pom, error) {
	if e, ok := r.em[coordinate]; ok {
		return nil, e
	}
	if p, ok := r.m[coordinate]; ok {
		return p, nil
	}
	return nil, nil
}

// fetchParent resolves a parent pom, preferring the local file named by the
// child's <relativePath> over a repository lookup.
//
// Maven resolves a parent from a repository only after the relative path has
// failed, and the relative path defaults to "../pom.xml" when omitted. Private
// parent poms that were never published are only reachable this way, so
// skipping it made every multi-module project with an unpublished parent
// resolve no properties at all.
func (r *resolveContext) fetchParent(ctx context.Context, c Coordinate, from *UnresolvedPom) (*UnresolvedPom, error) {
	if parent := r.fetchLocalParent(ctx, c, from); parent != nil {
		return parent, nil
	}
	selected, err := r.resolver.selectModelCoordinate(ctx, c)
	if err != nil {
		return nil, err
	}
	return r.resolver.fetchPom(ctx, selected)
}

func (r *resolveContext) fetchLocalParent(ctx context.Context, c Coordinate, from *UnresolvedPom) *UnresolvedPom {
	if from == nil || from.Path == "" {
		return nil
	}
	candidate, err := sourceParentPath(from)
	if err != nil {
		return nil
	}
	project, err := r.resolver.readSourcePom(ctx, candidate)
	if err != nil {
		return nil
	}
	// An incomplete ancestor does not discard this parent's independent facts;
	// inference reports that boundary before the identity guard below.
	r.resolver.inferSourceParent(ctx, project, map[string]bool{})
	if modelMatchesReference(localSourceCoordinate(ctx, project), c) {
		return project
	}
	// A relative path must match GAV (or its declared range), not artifactId alone.
	r.logger.Warn("relativePath points at a different pom, falling back to repository", zap.String("path", candidate), zap.String("want", c.ArtifactId), zap.String("got", project.Project.ArtifactID))
	return nil
}
