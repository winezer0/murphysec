package maven

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	list "github.com/bahlo/generic-list-go"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/scanerr"
	"go.uber.org/zap"
)

func ReadLocalProject(ctx context.Context, dir string) ([]*UnresolvedPom, error) {
	resolver, err := prepareResolver(ctx, dir)
	if err != nil {
		return nil, err
	}
	return resolver.readSourceProjects(resolver.resolutionContext(ctx), dir)
}

func readLocalProject(ctx context.Context, dir string) ([]*UnresolvedPom, error) {
	logger := logctx.Use(ctx)

	// Workaround for Maven CI Friendly Versions: https://maven.apache.org/maven-ci-friendly.html
	var revisionMap = map[string]string{}

	var moduleQ = list.New[string]()
	moduleQ.PushBack(filepath.Join(dir, "pom.xml"))

	var projectPomList []*UnresolvedPom

	var visitedPath = make(map[string]bool)
	for moduleQ.Len() > 0 {
		if err := ctx.Err(); err != nil {
			return projectPomList, err
		}
		pomPath, err := filepath.Abs(moduleQ.Front().Value)
		if err != nil {
			return projectPomList, err
		}
		moduleQ.Remove(moduleQ.Front())
		key := pomPath
		if runtime.GOOS == "windows" {
			key = strings.ToLower(key)
		}
		if visitedPath[key] {
			continue
		}
		visitedPath[key] = true

		current := filepath.Dir(pomPath)
		unresolved, e := readUnresolvedPomFile(ctx, pomPath)
		if e != nil {
			logger.Warn("Read pom failed", zap.String("path", current), zap.Error(e))
			scanerr.Add(ctx, scanerr.Param{
				Kind:    scanerr.KindMavenProfileResolution,
				Content: "Could not parse Maven POM " + pomPath + ": " + e.Error(),
			})
			continue
		}
		pom := unresolved.Project

		if pom.Properties.Entries != nil {
			if v := pom.Properties.Entries["revision"]; v != "" && !strings.Contains(v, "${") {
				revisionMap[pom.GroupID+pom.ArtifactID] = v
				if pom.Version == "${revision}" {
					pom.Version = v
				}
			}
		}
		if pom.Version != "" && !strings.Contains(pom.Version, "${") {
			revisionMap[pom.GroupID+pom.ArtifactID] = pom.Version
		}
		if pom.Parent.Version == "${revision}" {
			if v := revisionMap[pom.Parent.GroupID+pom.Parent.ArtifactID]; v != "" {
				pom.Parent.Version = v
			}
		}

		modules := append([]string(nil), pom.Modules...)
		// Maven performs automatic discovery on the source model, before
		// activated Profiles contribute their explicitly declared projects.
		if len(modules) == 0 && pom.Packaging == mavenAggregatorPackaging && isMaven41Model(pom) {
			modules = discoverMavenSubprojects(ctx, current)
		}
		for _, profile := range activeMavenProfiles(context.WithValue(ctx, moduleDiscoveryKey{}, true), pom, pomPath) {
			modules = append(modules, profile.Modules...)
		}
		for _, module := range modules {
			modulePath := filepath.Join(current, module)
			if filepath.Ext(modulePath) != ".xml" {
				modulePath = filepath.Join(modulePath, "pom.xml")
			}
			moduleQ.PushBack(modulePath)
		}

		projectPomList = append(projectPomList, unresolved)
	}

	return projectPomList, nil
}

const (
	mavenAggregatorPackaging       = "pom"
	mavenSubprojectDiscoveryFailed = "Could not discover Maven subprojects in %s: %v"
)

// discoverMavenSubprojects follows Maven 4's direct-child discovery only when
// explicit configuration or project Wrapper metadata selected that semantics.
func discoverMavenSubprojects(ctx context.Context, directory string) []string {
	semantics, _ := ctx.Value(mavenSemanticsKey{}).(mavenSemantics)
	if semantics == mavenSemanticsUnknown {
		reportMavenSemantics(ctx, mavenEvidenceMissing)
	}
	if semantics != mavenSemantics4 {
		return nil
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenModelUnsupported, Content: fmt.Sprintf(mavenSubprojectDiscoveryFailed, directory, err)})
		return nil
	}
	var modules []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		path := filepath.Join(directory, entry.Name(), "pom.xml")
		info, err := os.Stat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenModelUnsupported, Content: fmt.Sprintf(mavenSubprojectDiscoveryFailed, path, err)})
			continue
		}
		if !info.IsDir() {
			modules = append(modules, entry.Name())
		}
	}
	return modules
}
