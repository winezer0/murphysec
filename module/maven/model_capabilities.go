package maven

import (
	"context"
	"strings"

	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/scanerr"
)

const (
	mavenModel41                 = "4.1.0"
	mavenModel41Namespace        = "http://maven.apache.org/POM/4.1.0"
	mavenModel41Unsupported      = "Maven POM 4.1.0 features are not fully supported; known dependency facts are retained but parent and dependency version inference may be incomplete"
	mavenArtifactTypeUnsupported = "Maven 4 artifact type semantics are not supported; the declared dependency identity is retained"
	mavenTypeClasspathJar        = "classpath-jar"
	mavenTypeModularJar          = "modular-jar"
	mavenTypeProcessor           = "processor"
	mavenTypeClasspathProcessor  = "classpath-processor"
	mavenTypeModularProcessor    = "modular-processor"
)

// This is a coverage boundary, not a second model parser. Existing 4.0.0 facts
// remain usable; do not silently label a partially understood 4.1.0 model complete.
func reportMavenModelCapabilities(ctx context.Context, project *gopom.Project) {
	if isMaven41Model(project) {
		scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenModelUnsupported, Content: mavenModel41Unsupported})
		return
	}
	dependencies := append([]gopom.Dependency(nil), project.Dependencies...)
	dependencies = append(dependencies, project.DependencyManagement.Dependencies...)
	for _, profile := range project.Profiles {
		dependencies = append(dependencies, profile.Dependencies...)
		dependencies = append(dependencies, profile.DependencyManagement.Dependencies...)
	}
	for _, dependency := range dependencies {
		switch dependency.Type {
		case mavenTypeClasspathJar, mavenTypeModularJar, mavenTypeProcessor, mavenTypeClasspathProcessor, mavenTypeModularProcessor:
			scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenModelUnsupported, Content: mavenArtifactTypeUnsupported})
			return
		}
	}
}

func isMaven41Model(project *gopom.Project) bool {
	return strings.TrimSpace(project.ModelVersion) == mavenModel41 || project.XMLName.Space == mavenModel41Namespace
}
