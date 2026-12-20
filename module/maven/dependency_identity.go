package maven

import "github.com/vifraa/gopom"

const defaultDependencyType = "jar"

// dependencyIdentity is Maven's management/conflict key, not a POM cache key.
// Classifier variants share GAV metadata but must remain distinct artifacts.
type dependencyIdentity struct {
	group, artifact, typ, classifier string
}

func identityOf(dep gopom.Dependency) dependencyIdentity {
	typ := dep.Type
	if typ == "" {
		typ = defaultDependencyType
	}
	classifier := dep.Classifier
	if classifier == "" {
		switch typ {
		case "test-jar":
			classifier = "tests"
		case "java-source":
			classifier = "sources"
		case "javadoc":
			classifier = "javadoc"
		case "ejb-client":
			classifier = "client"
		}
	}
	return dependencyIdentity{dep.GroupID, dep.ArtifactID, typ, classifier}
}
