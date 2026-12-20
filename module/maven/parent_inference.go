package maven

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/winezer0/murphysec/v3/scanerr"
)

const (
	mavenParentInferenceFailed   = "Maven source parent inference failed for %s: %s; known dependency facts are retained"
	mavenParentInferenceEvidence = "Maven 4 version evidence is required"
	mavenParentInferenceDisabled = "relativePath explicitly disables local parent lookup"
	mavenParentInferenceCycle    = "local parent path cycle"
	mavenParentInferenceMismatch = "local parent does not match the declared coordinates"
	mavenParentInferenceIdentity = "local parent identity is unresolved"
)

// readSourceProjects normalizes source-only inheritance before registering
// reactor coordinates. Repository POMs never participate in path inference.
func (r *PomResolver) readSourceProjects(ctx context.Context, directory string) ([]*UnresolvedPom, error) {
	poms, err := readLocalProject(ctx, directory)
	if err != nil {
		return poms, err
	}
	for _, pom := range poms {
		r.inferSourceParent(ctx, pom, map[string]bool{})
	}
	for _, pom := range poms {
		r.addPom(pom)
	}
	return poms, ctx.Err()
}

func (r *PomResolver) inferSourceParent(ctx context.Context, source *UnresolvedPom, visiting map[string]bool) bool {
	if source.sourceParent == nil || source.ParentCoordinate() != nil {
		return true
	}
	fail := func(reason string) bool {
		if ctx.Err() == nil {
			scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenModelUnsupported, Content: fmt.Sprintf(mavenParentInferenceFailed, source.Path, reason)})
		}
		return false
	}
	if ctx.Err() != nil {
		return false
	}
	if semantics, _ := ctx.Value(mavenSemanticsKey{}).(mavenSemantics); semantics != mavenSemantics4 {
		return fail(mavenParentInferenceEvidence)
	}
	key := source.Path
	if resolved, err := filepath.EvalSymlinks(key); err == nil {
		key = resolved
	}
	if runtime.GOOS == "windows" {
		key = strings.ToLower(key)
	}
	if visiting[key] {
		return fail(mavenParentInferenceCycle)
	}
	visiting[key] = true
	defer delete(visiting, key)
	path, err := sourceParentPath(source)
	if err != nil {
		return fail(err.Error())
	}
	parent, err := readUnresolvedPomFile(ctx, path)
	if err != nil {
		return fail(err.Error())
	}
	if !r.inferSourceParent(ctx, parent, visiting) {
		return false
	}
	actual := localSourceCoordinate(ctx, parent)
	if !actual.Complete() || parent.Project.ArtifactID == "" {
		return fail(mavenParentInferenceIdentity)
	}
	requested := source.Project.Parent
	properties := sourceModelProperties(ctx, source)
	requested.GroupID = properties.Resolve(requested.GroupID)
	requested.ArtifactID = properties.Resolve(requested.ArtifactID)
	requested.Version = properties.Resolve(requested.Version)
	if requested.GroupID != "" && requested.GroupID != actual.GroupId || requested.ArtifactID != "" && requested.ArtifactID != actual.ArtifactId || requested.Version != "" && !modelMatchesReference(actual, Coordinate{actual.GroupId, actual.ArtifactId, requested.Version}) {
		return fail(mavenParentInferenceMismatch)
	}
	if requested.GroupID == "" {
		requested.GroupID = actual.GroupId
	}
	if requested.ArtifactID == "" {
		requested.ArtifactID = actual.ArtifactId
	}
	if requested.Version == "" {
		requested.Version = actual.Version
	}
	source.Project.Parent = requested
	return true
}

func sourceModelProperties(ctx context.Context, source *UnresolvedPom) *properties {
	properties := newProperties()
	properties.PutMap(source.Project.Properties.Entries)
	for _, profile := range activeMavenProfiles(ctx, source.Project, source.Path) {
		properties.PutMap(profile.Properties.Entries)
	}
	properties.PutMap(mavenProfileProperties(ctx, mavenProfileArgs(ctx)))
	return properties
}

func localSourceCoordinate(ctx context.Context, source *UnresolvedPom) Coordinate {
	properties := sourceModelProperties(ctx, source)
	coordinate := source.Coordinate()
	return Coordinate{properties.Resolve(coordinate.GroupId), properties.Resolve(coordinate.ArtifactId), properties.Resolve(coordinate.Version)}
}

func sourceParentPath(source *UnresolvedPom) (string, error) {
	if source.sourceParent != nil && source.sourceParent.RelativePath != nil && *source.sourceParent.RelativePath == "" {
		return "", fmt.Errorf("%s", mavenParentInferenceDisabled)
	}
	rel := source.Project.Parent.RelativePath
	if rel == "" {
		rel = filepath.Join("..", "pom.xml")
	}
	path := filepath.Join(filepath.Dir(source.Path), rel)
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		path = filepath.Join(path, "pom.xml")
	}
	return path, nil
}
