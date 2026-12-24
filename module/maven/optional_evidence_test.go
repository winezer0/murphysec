package maven

import (
	"github.com/winezer0/scago/inventory"
	"testing"
)

func TestExternalOptionalEvidenceDoesNotCreateDependency(t *testing.T) {
	tree := mediationTree(t, `<dependencies>`+fixtureDependency("left", "1", "")+fixtureDependency("target", "1", "")+`</dependencies>`,
		fixturePom("left", "1", `<dependencies>`+fixtureDependency("target", "1", `<optional>true</optional>`)+`</dependencies>`), fixturePom("target", "1", ""))
	if len(tree.Children) != 2 || len(tree.UnpropagatedDeclarations) != 1 {
		t.Fatalf("%+v", tree)
	}
	d := tree.UnpropagatedDeclarations[0]
	if d.NodeID != "" || d.Reason != inventory.ReasonExternalOptional || d.SubjectPURL == "" || d.OwnerPURL == "" || d.Optional == nil || !*d.Optional || len(d.Evidence) == 0 {
		t.Fatalf("%+v", d)
	}
	for _, child := range tree.Children {
		if child.ArtifactId == "left" && len(child.Children) != 0 {
			t.Fatal("optional became effective edge")
		}
	}
}
