package maven

import (
	"context"
	"encoding/xml"
	"testing"

	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v4/scanerr"
	"github.com/winezer0/scago/inventory"
	"github.com/winezer0/scago/versionaudit/mavenversion"
)

func TestProfileUnknownCoverageImpact(t *testing.T) {
	for _, tc := range []struct {
		name, body, sibling string
		external, partial   bool
	}{
		{"build only", `<build><plugins/></build>`, "", false, false},
		{"no dependency model fields", `<reporting/>`, "", false, false},
		{"properties may be inherited", `<properties><library.version>2</library.version></properties>`, "", false, true},
		{"dependency declaration", `<dependencies><dependency><groupId>g</groupId><artifactId>lib</artifactId><version>1</version></dependency></dependencies>`, "", false, true},
		{"repository changes lookup", `<repositories><repository><id>private</id><url>https://repo.invalid</url></repository></repositories>`, "", false, true},
		{"source modules", `<modules><module>child</module></modules>`, "", false, true},
		{"external reactor modules", `<modules><module>child</module></modules>`, "", true, false},
		{"suppresses default dependency", `<build/>`, `<profile><id>default</id><activation><activeByDefault>true</activeByDefault></activation><dependencies><dependency><groupId>g</groupId><artifactId>lib</artifactId><version>1</version></dependency></dependencies></profile>`, false, true},
		{"suppresses default property", `<build/>`, `<profile><id>default</id><activation><activeByDefault>true</activeByDefault></activation><properties><library.version>1</library.version></properties></profile>`, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, scenario := range []bool{false, true} {
				ctx := context.WithValue(scanerr.WithCtx(context.Background()), moduleDiscoveryKey{}, !tc.external)
				var project gopom.Project
				if err := xml.Unmarshal([]byte(`<project><groupId>g</groupId><artifactId>root</artifactId><version>1</version><profiles><profile><id>unknown</id><activation><file><exists>target-marker</exists></file></activation>`+tc.body+`</profile>`+tc.sibling+`</profiles></project>`), &project); err != nil {
					t.Fatal(err)
				}
				if scenario {
					targets, _ := mavenversion.Targets("21", "")
					_, _, err := mavenversion.Explore(ctx, targets, inventory.MavenExplorationLimits{}, func(branch context.Context) (int, error) {
						selectTargetMavenProfiles(branch, &project, "g:root:1", inventory.MavenEnvironment{JDK: "21"})
						return 0, nil
					})
					if err != nil {
						t.Fatal(err)
					}
				} else {
					selectTargetMavenProfiles(ctx, &project, "g:root:1", inventory.MavenEnvironment{JDK: "21"})
				}
				found := false
				for _, warning := range scanerr.GetAll(ctx) {
					if warning.Kind != scanerr.KindMavenProfileActivationUnknown {
						continue
					}
					found = true
					d := warning.Diagnostic()
					if d.Incomplete() != tc.partial || d.Profile != "unknown" || d.POM != "g:root:1" || len(d.UnknownConditions) == 0 {
						t.Fatalf("scenario=%t diagnostic=%+v", scenario, d)
					}
					if !tc.partial && (d.Severity != inventory.DiagnosticSeverityInfo || d.Category != inventory.DiagnosticPolicy) {
						t.Fatalf("diagnostic=%+v", d)
					}
				}
				// Relevant known hypotheses need not retain an unknown diagnostic.
				if !scenario && !found || !tc.partial && !found {
					t.Fatalf("scenario=%t lost unknown activation", scenario)
				}
			}
		})
	}
}
