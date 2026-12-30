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
			results, _, err := mavenversion.Explore(ctx, targets, inventory.MavenExplorationLimits{}, func(branch context.Context) (int, error) {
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

func TestTargetProfilePredicateCorrelation(t *testing.T) {
	tests := []struct {
		name           string
		activations    []string
		separateOwners bool
		neutral        bool
		graphs         int
		maxActive      int
	}{
		{"shared environment across POMs", []string{
			"<property><name>env.CI</name></property>",
			"<property><name>env.CI</name></property>",
			"<property><name>env.CI</name></property>",
			"<property><name>env.CI</name></property>",
			"<property><name>env.CI</name></property>",
			"<property><name>env.CI</name></property>",
			"<property><name>env.CI</name></property>",
			"<property><name>env.CI</name></property>",
			"<property><name>env.CI</name></property>",
		}, true, false, 2, 9},
		{"different OS predicates in one POM", []string{
			"<os><arch>amd64</arch></os>", "<os><arch>aarch64</arch></os>",
		}, false, false, 3, 1},
		{"complementary files", []string{
			"<file><exists>flag</exists></file>", "<file><missing>flag</missing></file>",
		}, false, false, 2, 1},
		{"different file owners", []string{
			"<file><exists>flag</exists></file>", "<file><exists>flag</exists></file>",
		}, true, false, 4, 2},
		{"environment values", []string{
			"<property><name>env.CI</name><value>one</value></property>",
			"<property><name>env.CI</name><value>two</value></property>",
		}, false, false, 3, 1},
		{"neutral unsupported JDK", []string{
			"<jdk>[invalid1</jdk>", "<jdk>[invalid2</jdk>", "<jdk>[invalid3</jdk>",
			"<jdk>[invalid4</jdk>", "<jdk>[invalid5</jdk>", "<jdk>[invalid6</jdk>",
			"<jdk>[invalid7</jdk>", "<jdk>[invalid8</jdk>", "<jdk>[invalid9</jdk>",
		}, false, true, 1, 0},
		{"known false property veto", []string{
			"<jdk>[invalid</jdk><property><name>not.configured</name></property>",
		}, false, false, 1, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var models []string
			var profiles strings.Builder
			for i, activation := range tt.activations {
				dependency := fmt.Sprintf("<dependencies><dependency><groupId>g</groupId><artifactId>d%d</artifactId><version>1</version></dependency></dependencies>", i)
				if tt.neutral {
					dependency = "<build><plugins/></build>"
				}
				fmt.Fprintf(&profiles, "<profile><id>p%d</id><activation>%s</activation>%s</profile>", i, activation, dependency)
				if tt.separateOwners || i == len(tt.activations)-1 {
					models = append(models, fmt.Sprintf("<project><groupId>g</groupId><artifactId>owner%d</artifactId><version>1</version><profiles>%s</profiles></project>", i, profiles.String()))
					profiles.Reset()
				}
			}
			targets, err := mavenversion.Targets("21", "")
			if err != nil {
				t.Fatal(err)
			}
			results, _, err := mavenversion.Explore(scanerr.WithCtx(context.Background()), targets, inventory.MavenExplorationLimits{}, func(branch context.Context) (int, error) {
				n := 0
				for _, model := range models {
					var p gopom.Project
					if err := xml.Unmarshal([]byte(model), &p); err != nil {
						return 0, err
					}
					for _, profile := range selectTargetMavenProfiles(branch, &p, "", inventory.MavenEnvironment{JDK: "21"}) {
						n += len(profile.Dependencies)
					}
				}
				if tt.neutral && len(scanerr.GetAll(branch)) == 0 {
					t.Fatal("neutral uncertainty lost")
				}
				return n, nil
			})
			if err != nil || len(results) != tt.graphs {
				t.Fatalf("graphs=%v want=%d err=%v", results, tt.graphs, err)
			}
			found := 0
			for _, n := range results {
				if n > tt.maxActive {
					t.Fatalf("impossible activations=%d max=%d", n, tt.maxActive)
				}
				if n > found {
					found = n
				}
			}
			if found != tt.maxActive {
				t.Fatalf("possible dependency lost: graphs=%v max=%d", results, tt.maxActive)
			}
		})
	}
}

func TestTargetDependencyModelModules(t *testing.T) {
	for _, discovery := range []bool{false, true} {
		t.Run(fmt.Sprint(discovery), func(t *testing.T) {
			ctx := context.WithValue(scanerr.WithCtx(context.Background()), moduleDiscoveryKey{}, discovery)
			targets, _ := mavenversion.Targets("21", "")
			results, _, err := mavenversion.Explore(ctx, targets, inventory.MavenExplorationLimits{}, func(branch context.Context) (int, error) {
				var p gopom.Project
				if err := xml.Unmarshal([]byte("<project><groupId>g</groupId><artifactId>root</artifactId><version>1</version><profiles><profile><id>modules</id><activation><jdk>[invalid</jdk></activation><modules><module>child</module></modules></profile></profiles></project>"), &p); err != nil {
					return 0, err
				}
				n := 0
				for _, profile := range selectTargetMavenProfiles(branch, &p, "pom.xml", inventory.MavenEnvironment{JDK: "21"}) {
					n += len(profile.Modules)
				}
				return n, nil
			})
			want := 1
			if discovery {
				want = 2
			}
			if err != nil || len(results) != want {
				t.Fatalf("results=%v want=%d err=%v", results, want, err)
			}
			if !discovery && len(scanerr.GetAll(ctx)) == 0 {
				t.Fatal("external uncertainty lost")
			}
		})
	}
}
