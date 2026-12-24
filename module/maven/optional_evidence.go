package maven

import (
	packageurl "github.com/package-url/packageurl-go"
	"github.com/vifraa/gopom"
	"github.com/winezer0/scago/inventory"
	"strings"
)

// optionalDeclaration describes observed syntax without creating a consumer edge
// or resolving the optional artifact's metadata.
func optionalDeclaration(pom *Pom, owner *dependencyOccurrence, dep gopom.Dependency) inventory.Declaration {
	d := pom.dependencyDeclaration(dep)
	optional := true
	d.Optional = &optional
	d.NodeID, d.ID = "", ""
	d.Scope, d.DeclaredScope = dep.Scope, dep.Scope
	d.Disposition, d.Reason = inventory.DeclarationNotPropagated, inventory.ReasonExternalOptional
	qualifiers := packageurl.Qualifiers{}
	if dep.Type != "" {
		qualifiers = append(qualifiers, packageurl.Qualifier{Key: "type", Value: dep.Type})
	}
	if dep.Classifier != "" {
		qualifiers = append(qualifiers, packageurl.Qualifier{Key: "classifier", Value: dep.Classifier})
	}
	subject := packageurl.PackageURL{Type: packageurl.TypeMaven, Namespace: dep.GroupID, Name: dep.ArtifactID, Version: dep.Version, Qualifiers: qualifiers}
	ownerPURL := packageurl.PackageURL{Type: packageurl.TypeMaven, Namespace: pom.GroupId, Name: pom.ArtifactId, Version: pom.Version}
	d.SubjectPURL = subject.ToString()
	d.OwnerPURL = ownerPURL.ToString()
	path := []string{}
	for p := owner; p != nil; p = p.Parent {
		path = append([]string{p.Coordinate.Name() + ":" + p.Version}, path...)
	}
	d.Context = map[string]string{"dependency_path": strings.Join(path, " -> ")}
	for _, e := range dep.Exclusions {
		d.Exclusions = append(d.Exclusions, e.GroupID+":"+e.ArtifactID)
	}
	return d
}
