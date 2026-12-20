package maven

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/winezer0/murphysec/v3/scanerr"
)

func TestMaven4ModelCapabilitiesRemainExplicitlyPartial(t *testing.T) {
	for _, test := range []struct {
		name, version, body string
		warning             bool
	}{
		{"legacy control", "4.0.0", "", false},
		{"new subprojects", "4.1.0", `<subprojects><subproject>child</subproject></subprojects>`, true},
		{"parent inference", "4.1.0", `<parent><groupId>fixture</groupId><artifactId>parent</artifactId></parent>`, true},
		{"new processor type", "4.0.0", `<dependencyManagement><dependencies>` + fixtureDependency("processor", "1", "<type>processor</type>") + `</dependencies></dependencyManagement>`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "pom.xml")
			writeProfilePom(t, path, `<project><modelVersion>`+test.version+`</modelVersion>`+fixturePom("root", "1", test.body+`<dependencies>`+fixtureDependency("known", "1", "")+`</dependencies>`)+`</project>`)
			ctx := scanerr.WithCtx(context.Background())
			pom, err := readUnresolvedPomFile(ctx, path)
			warnings := scanerr.GetAll(ctx)
			if err != nil || len(pom.Project.Dependencies) != 1 || pom.Project.Dependencies[0].ArtifactID != "known" || (len(warnings) > 0) != test.warning {
				t.Fatalf("model facts/coverage lost: error=%v warnings=%+v", err, warnings)
			}
			if test.warning && warnings[0].Kind != scanerr.KindMavenModelUnsupported {
				t.Fatalf("wrong warning: %+v", warnings)
			}
		})
	}
}
