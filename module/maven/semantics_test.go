package maven

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/toolver"
)

func TestMavenSemanticsEvidence(t *testing.T) {
	for _, test := range []struct {
		name, explicit, wrapper string
		want                    mavenSemantics
		warn                    bool
	}{
		{"none", "", "", mavenSemanticsUnknown, false},
		{"explicit three", "maven3.9.5", "", mavenSemantics3, false},
		{"explicit four", "4", "", mavenSemantics4, false},
		{"wrapper four", "", "https\\://private.example/apache-maven-4.0.0-rc-7-bin.zip", mavenSemantics4, false},
		{"wrapper three", "", "https://private.example/apache-maven-3.9.9-bin.tar.gz?token=SECRET", mavenSemantics3, false},
		{"explicit wins", "3", "https://private.example/apache-maven-4.0.0-rc-7-bin.zip", mavenSemantics3, true},
		{"invalid explicit does not guess", "5", "https://private.example/apache-maven-4.0.0-rc-7-bin.zip", mavenSemanticsUnknown, true},
		{"unrecognizable wrapper", "", "https://private.example/custom.zip?token=SECRET", mavenSemanticsUnknown, true},
		{"oversized wrapper", "", strings.Repeat("x", mavenEvidenceLimit+1), mavenSemanticsUnknown, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := isolatedMavenHome(t)
			if test.wrapper != "" {
				writeProfilePom(t, filepath.Join(root, ".mvn", "wrapper", mavenWrapperProperties), "distributionUrl="+test.wrapper)
			}
			t.Setenv("MAVEN_HOME", "must-not-determine-semantics")
			ctx := scanerr.WithCtx(toolver.WithConfig(context.Background(), &toolver.Config{Maven: toolver.Maven{MavenVersion: test.explicit}}))
			got := selectMavenSemantics(ctx, filepath.Join(root, "module", "nested"))
			warnings := scanerr.GetAll(ctx)
			if got != test.want || (len(warnings) > 0) != test.warn {
				t.Fatalf("semantics=%v warnings=%+v", got, warnings)
			}
			for _, warning := range warnings {
				if warning.Kind != scanerr.KindMavenSemanticsUnknown || strings.Contains(warning.Content, "SECRET") {
					t.Fatalf("unsafe version diagnostic: %+v", warning)
				}
			}
		})
	}
}

func TestMavenSemanticsDoesNotExecuteWrapperOrUsePOMVersion(t *testing.T) {
	root := isolatedMavenHome(t)
	writeProfilePom(t, filepath.Join(root, "pom.xml"), `<project><modelVersion>4.0.0</modelVersion></project>`)
	writeProfilePom(t, filepath.Join(root, "mvnw.cmd"), "invalid executable")
	writeProfilePom(t, filepath.Join(root, ".mvn", "settings.xml"), `<settings/>`)
	if got := selectMavenSemantics(context.Background(), root); got != mavenSemanticsUnknown {
		t.Fatalf("POM model version or executable was treated as version evidence: %v", got)
	}
	writeProfilePom(t, filepath.Join(root, "module", ".mvn", "settings.xml"), `<settings/>`)
	writeProfilePom(t, filepath.Join(root, ".mvn", "wrapper", mavenWrapperProperties), "distributionUrl=https://example/apache-maven-4.0.0-bin.zip")
	if got := selectMavenSemantics(context.Background(), filepath.Join(root, "module")); got != mavenSemanticsUnknown {
		t.Fatalf("crossed nearest project root: %v", got)
	}
	if _, err := os.Stat(filepath.Join(root, "unexpected-build.txt")); !os.IsNotExist(err) {
		t.Fatal("unexpected build artifact")
	}
}
