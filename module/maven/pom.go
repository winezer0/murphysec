package maven

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/scago/inventory"
	"github.com/winezer0/scago/versionaudit/mavenversion"
	"golang.org/x/text/encoding/ianaindex"
	"io"
	"os"
)

type UnresolvedPom struct {
	Project *gopom.Project
	Path    string
	// evidencePath records repository storage without enabling relative-parent resolution.
	evidencePath      string
	sourceParent      *sourceParent
	inferredVersions  map[dependencyIdentity]string
	versionExpression string
}

func (u UnresolvedPom) Coordinate() Coordinate {
	c := Coordinate{
		GroupId:    u.Project.GroupID,
		ArtifactId: u.Project.ArtifactID,
		Version:    u.Project.Version,
	}
	if c.GroupId == "" {
		c.GroupId = u.Project.Parent.GroupID
	}
	if c.ArtifactId == "" {
		c.ArtifactId = u.Project.Parent.ArtifactID
	}
	if c.Version == "" || c.Version == "${parent.version}" || c.Version == "${project.parent.version}" {
		c.Version = u.Project.Parent.Version
	}
	return c
}

func (u UnresolvedPom) ParentCoordinate() *Coordinate {
	p := u.Project.Parent
	c := Coordinate{GroupId: p.GroupID, ArtifactId: p.ArtifactID, Version: p.Version}
	if !c.modelReferenceComplete() {
		return nil
	}
	return &c
}

type Pom struct {
	diagnostics []scanerr.Param
	dir         string
	project     *gopom.Project
	// dependencies
	depSet *pomDependencySet
	// dependencyManagement
	depmSet *pomDependencySet
	Coordinate
	properties        *properties
	repositories      []gopom.Repository
	inferredVersions  map[dependencyIdentity]string
	declarations      map[dependencyIdentity]inventory.Declaration
	appliedManagement map[dependencyIdentity]bool
}

// ListDependencies 返回全部已解析属性的依赖
func (p *Pom) ListDependencies() (rs []gopom.Dependency) {
	for _, dep := range p.depSet.listAll() {
		r := p.resolveDependencyProperty(dep)
		rs = append(rs, r)
	}
	return
}

// ListDependencyManagements 返回全部已解析属性的依赖管理
func (p *Pom) ListDependencyManagements() (rs []gopom.Dependency) {
	for _, dep := range p.depmSet.listAll() {
		r := p.resolveDependencyProperty(dep)
		rs = append(rs, r)
	}
	return
}

func (p Pom) resolveDependencyProperty(dep gopom.Dependency) gopom.Dependency {
	return gopom.Dependency{
		GroupID:    p.properties.Resolve(dep.GroupID),
		ArtifactID: p.properties.Resolve(dep.ArtifactID),
		Version:    p.properties.Resolve(dep.Version),
		Type:       p.properties.Resolve(dep.Type),
		Classifier: p.properties.Resolve(dep.Classifier),
		Scope:      p.properties.Resolve(dep.Scope),
		SystemPath: p.properties.Resolve(dep.SystemPath),
		Exclusions: dep.Exclusions,
		Optional:   p.properties.Resolve(dep.Optional),
	}
}

func (p Pom) ParentCoordinate() *Coordinate {
	f := p.project.Parent
	c := Coordinate{GroupId: f.GroupID, ArtifactId: f.ArtifactID, Version: f.Version}
	if !c.modelReferenceComplete() {
		return nil
	}
	return &c
}

func readPomFile(ctx context.Context, path string) (*gopom.Project, error) {
	pom, err := readUnresolvedPomFile(ctx, path)
	if err != nil {
		return nil, err
	}
	return pom.Project, nil
}

func readUnresolvedPomFile(ctx context.Context, path string) (*UnresolvedPom, error) {
	logger := logctx.Use(ctx)
	logger.Sugar().Debugf("Read pom: %s", path)
	data, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	logger.Sugar().Debugf("Parse pom: %s", path)
	project, e := parseUnresolvedPom(data)
	if e != nil {
		return nil, e
	}
	project.Path = path
	recordJavaDeclarations(ctx, data, path)
	reportMavenModelCapabilities(ctx, project.Project)
	return project, nil
}

func parseUnresolvedPom(data []byte) (*UnresolvedPom, error) {
	project, err := parseSourceProject(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	return &UnresolvedPom{Project: &project.Project, sourceParent: project.Parent, versionExpression: project.Project.Version}, nil
}

func recordJavaDeclarations(ctx context.Context, data []byte, path string) {
	diagnostics, candidates := mavenversion.JavaDeclarations(data, path)
	for _, d := range diagnostics {
		scanerr.Add(ctx, scanerr.Param{Kind: d.Code, Content: d.Message, POM: path, Profile: d.Profile, Evidence: d.Evidence, Information: true})
	}
	if scenario := mavenversion.ScenarioFrom(ctx); scenario != nil {
		scenario.Candidates(candidates)
	}
}

// sourceProject retains Maven 4 declarations omitted by the dependency's model.
// Normalize them at the XML boundary so Profile selection and reactor traversal
// continue to have one implementation and keep the existing external model.
type sourceProject struct {
	gopom.Project
	Parent      *sourceParent   `xml:"parent"`
	Subprojects []string        `xml:"subprojects>subproject"`
	Profiles    []sourceProfile `xml:"profiles>profile"`
}

type sourceParent struct {
	gopom.Parent
	RelativePath *string `xml:"relativePath"`
}

type sourceProfile struct {
	gopom.Profile
	Subprojects []string `xml:"subprojects>subproject"`
}

func parsePom(reader io.Reader) (*gopom.Project, error) {
	project, err := parseSourceProject(reader)
	if err != nil {
		return nil, err
	}
	return &project.Project, nil
}

func parseSourceProject(reader io.Reader) (*sourceProject, error) {
	decoder := xml.NewDecoder(reader)
	decoder.CharsetReader = pomCharsetReader
	var project sourceProject
	if e := decoder.Decode(&project); e != nil {
		return nil, ErrParsePomFailed.Wrap(e)
	}
	if project.Parent != nil {
		project.Project.Parent = project.Parent.Parent
		if project.Parent.RelativePath != nil {
			project.Project.Parent.RelativePath = *project.Parent.RelativePath
		}
	}
	project.Project.Modules = append(project.Project.Modules, project.Subprojects...)
	for _, profile := range project.Profiles {
		profile.Profile.Modules = append(profile.Profile.Modules, profile.Subprojects...)
		project.Project.Profiles = append(project.Project.Profiles, profile.Profile)
	}
	return &project, nil
}

func pomCharsetReader(charset string, input io.Reader) (io.Reader, error) {
	enc, err := ianaindex.IANA.Encoding(charset)
	if err != nil {
		return nil, fmt.Errorf("charset %s: %s", charset, err.Error())
	}
	if enc == nil {
		// Assume it's compatible with (a subset of) UTF-8 encoding
		// Bug: https://github.com/golang/go/issues/19421
		return input, nil
	}
	return enc.NewDecoder().Reader(input), nil
}
