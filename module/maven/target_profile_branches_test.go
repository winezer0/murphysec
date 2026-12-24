package maven

import (
	"context"
	"encoding/xml"
	"fmt"
	"strings"
	"testing"

	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/scago/inventory"
	"github.com/winezer0/scago/versionaudit/mavenversion"
)

func TestTargetProfilesSkipGraphNeutralBranches(t *testing.T) {
	for _, defaultDependency := range []bool{false, true} {
		t.Run(fmt.Sprint(defaultDependency), func(t *testing.T) {
			var profiles strings.Builder
			count := 9
			if defaultDependency {
				count = 1
				profiles.WriteString(`<profile><id>default</id><activation><activeByDefault>true</activeByDefault></activation><dependencies><dependency><groupId>g</groupId><artifactId>target</artifactId><version>1</version></dependency></dependencies></profile>`)
			}
			for i := 0; i < count; i++ {
				fmt.Fprintf(&profiles, `<profile><id>docs-%d</id><activation><file><exists>docs-%d</exists></file></activation><build><plugins/></build></profile>`, i, i)
			}
			var project gopom.Project
			if err := xml.Unmarshal([]byte(`<project><groupId>g</groupId><artifactId>root</artifactId><version>1</version><profiles>`+profiles.String()+`</profiles></project>`), &project); err != nil {
				t.Fatal(err)
			}
			targets, err := mavenversion.Targets("21", "")
			if err != nil {
				t.Fatal(err)
			}
			ctx := scanerr.WithCtx(context.Background())
			results, _, err := mavenversion.Explore(ctx, targets, func(branch context.Context) (int, error) {
				active := selectTargetMavenProfiles(branch, &project, "pom.xml", inventory.MavenEnvironment{JDK: "21"})
				n := 0
				for _, profile := range active {
					n += len(profile.Dependencies)
				}
				return n, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			want := 1
			if defaultDependency {
				want = 2
			}
			if len(results) != want {
				t.Fatalf("native scenarios=%d want=%d", len(results), want)
			}
			if defaultDependency && results[0]+results[1] != 1 {
				t.Fatalf("build-only activation lost default dependency suppression: %v", results)
			}
			if !defaultDependency && len(scanerr.GetAll(ctx)) == 0 {
				t.Fatal("unknown activation diagnostic lost")
			}
		})
	}
}
