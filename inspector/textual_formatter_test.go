package inspector

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
)

func TestComponentPURL(t *testing.T) {
	cases := []struct {
		name      string
		component model.Component
		want      string
	}{
		{
			name:      "maven platform variant",
			component: model.Component{CompName: "io.netty:native", CompVersion: "1", MavenType: "jar", MavenClassifier: "linux-x86_64", EcoRepo: model.EcoRepo{Ecosystem: "maven"}},
			want:      "pkg:maven/io.netty/native@1?classifier=linux-x86_64",
		},
		{
			name:      "maven unversioned qualified identity",
			component: model.Component{CompName: "fixture:target", MavenType: "test-jar", MavenClassifier: "tests", EcoRepo: model.EcoRepo{Ecosystem: "maven"}},
			want:      "pkg:maven/fixture/target?classifier=tests&type=test-jar",
		},
		{
			name:      "maven splits group and artifact",
			component: model.Component{CompName: "com.google.guava:guava", CompVersion: "30.0-jre", EcoRepo: model.EcoRepo{Ecosystem: "maven"}},
			want:      "pkg:maven/com.google.guava/guava@30.0-jre",
		},
		{
			name:      "maven without a group keeps a bare name",
			component: model.Component{CompName: "guava", CompVersion: "30.0-jre", EcoRepo: model.EcoRepo{Ecosystem: "maven"}},
			want:      "pkg:maven/guava@30.0-jre",
		},
		{
			name:      "npm scoped package encodes the scope separator",
			component: model.Component{CompName: "@angular/core", CompVersion: "12.3.1", EcoRepo: model.EcoRepo{Ecosystem: "npm"}},
			want:      "pkg:npm/%40angular/core@12.3.1",
		},
		{
			name:      "npm plain package",
			component: model.Component{CompName: "lodash", CompVersion: "4.17.21", EcoRepo: model.EcoRepo{Ecosystem: "npm"}},
			want:      "pkg:npm/lodash@4.17.21",
		},
		{
			name:      "go keeps the module path",
			component: model.Component{CompName: "github.com/gorilla/mux", CompVersion: "v1.7.4", EcoRepo: model.EcoRepo{Ecosystem: "go"}},
			want:      "pkg:golang/github.com/gorilla/mux@v1.7.4",
		},
		{
			name:      "pypi uses the pypi type",
			component: model.Component{CompName: "requests", CompVersion: "2.19.1", EcoRepo: model.EcoRepo{Ecosystem: "pypi"}},
			want:      "pkg:pypi/requests@2.19.1",
		},
		{
			name:      "bundler maps to the gem type",
			component: model.Component{CompName: "rails", CompVersion: "6.0.0", EcoRepo: model.EcoRepo{Ecosystem: "bundler"}},
			want:      "pkg:gem/rails@6.0.0",
		},
		{
			name:      "pubspec maps to the pub type",
			component: model.Component{CompName: "http", CompVersion: "0.13.0", EcoRepo: model.EcoRepo{Ecosystem: "pubspec"}},
			want:      "pkg:pub/http@0.13.0",
		},
		{
			name:      "rebar maps to the hex type",
			component: model.Component{CompName: "cowboy", CompVersion: "2.9.0", EcoRepo: model.EcoRepo{Ecosystem: "rebar"}},
			want:      "pkg:hex/cowboy@2.9.0",
		},
		{
			// Verified against the real OSV Hex database: ash 3.5.0 is the
			// version named by EEF-CVE-2025-48042 and EEF-CVE-2025-48043.
			name:      "rebar advisory version",
			component: model.Component{CompName: "ash", CompVersion: "3.5.0", EcoRepo: model.EcoRepo{Ecosystem: "rebar"}},
			want:      "pkg:hex/ash@3.5.0",
		},
		{
			name:      "cran packages use the cran type",
			component: model.Component{CompName: "readxl", CompVersion: "1.4.1", EcoRepo: model.EcoRepo{Ecosystem: "cran"}},
			want:      "pkg:cran/readxl@1.4.1",
		},
		{
			// META.json yields module names, and ':' is legal in a purl name.
			name:      "perl maps to the cpan type",
			component: model.Component{CompName: "Text::CSV", CompVersion: "2.00", EcoRepo: model.EcoRepo{Ecosystem: "perl"}},
			want:      "pkg:cpan/Text::CSV@2.00",
		},
		{
			name:      "swift keeps host and owner in the namespace",
			component: model.Component{CompName: "github.com/Alamofire/Alamofire", CompVersion: "5.4.3", EcoRepo: model.EcoRepo{Ecosystem: "spm"}},
			want:      "pkg:swift/github.com/Alamofire/Alamofire@5.4.3",
		},
		{
			name:      "swift without a path yields a bare name",
			component: model.Component{CompName: "Alamofire", CompVersion: "5.4.3", EcoRepo: model.EcoRepo{Ecosystem: "spm"}},
			want:      "pkg:swift/Alamofire@5.4.3",
		},
		{
			// ohpm (OpenHarmony) has no package-url type. Omitting the purl is
			// deliberate: inventing one would point consumers at a namespace
			// that does not exist.
			name:      "ohpm has no purl type",
			component: model.Component{CompName: "@ohos/hypium", CompVersion: "1.0.6", EcoRepo: model.EcoRepo{Ecosystem: "ohpm"}},
			want:      "",
		},
		{
			name:      "unknown ecosystem yields nothing",
			component: model.Component{CompName: "foo", CompVersion: "1.0", EcoRepo: model.EcoRepo{Ecosystem: "somethingelse"}},
			want:      "",
		},
		{
			name:      "empty name yields nothing",
			component: model.Component{CompName: "", CompVersion: "1.0", EcoRepo: model.EcoRepo{Ecosystem: "maven"}},
			want:      "",
		},
		{
			name:      "missing version omits the @ suffix",
			component: model.Component{CompName: "lodash", CompVersion: "", EcoRepo: model.EcoRepo{Ecosystem: "npm"}},
			want:      "pkg:npm/lodash",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := componentPURL(c.component); got != c.want {
				t.Errorf("componentPURL(%+v) = %q, want %q", c.component, got, c.want)
			}
		})
	}
}

func TestSPDXPreservesMavenVariants(t *testing.T) {
	module := model.Module{PackageManager: "maven"}
	for _, classifier := range []string{"linux-x86_64", "osx-aarch_64"} {
		module.Dependencies = append(module.Dependencies, model.DependencyItem{
			Component:          model.Component{CompName: "io.netty:native", CompVersion: "1", MavenType: "jar", MavenClassifier: classifier, EcoRepo: model.EcoRepo{Ecosystem: "maven"}},
			DependencyRelation: model.DependencyRelationDirect,
		})
	}
	var document struct {
		Packages []struct {
			ExternalRefs []struct {
				Type    string `json:"referenceType"`
				Locator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(BuildSpdx(&model.ScanTask{Modules: []model.Module{module}}), &document); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, item := range document.Packages {
		for _, reference := range item.ExternalRefs {
			if reference.Type == "purl" {
				got[reference.Locator] = true
			}
		}
	}
	if len(document.Packages) != 2 || !got["pkg:maven/io.netty/native@1?classifier=linux-x86_64"] || !got["pkg:maven/io.netty/native@1?classifier=osx-aarch_64"] {
		t.Fatalf("SPDX variants = %+v", got)
	}
}

func TestSPDXPreservesPackagingAssessmentWithoutCoverageWarning(t *testing.T) {
	configured := "true"
	assessment := &model.MavenPackaging{Basis: model.PackagingBasisPOM, Packaging: "jar", Plans: []model.MavenPackagingPlan{{Plugin: "org.springframework.boot:spring-boot-maven-plugin", Version: "4.0.6", State: model.PackagingUnknown, Parameters: []model.MavenPackagingParameter{{Name: "includeOptional", ConfiguredValue: &configured, Value: "true", Source: model.PackagingParameterExplicit, Rule: "boot-repackage-4.0.0..4.0.10", Reference: "https://docs.spring.io/spring-boot/4.0/maven-plugin/packaging.html#includeOptional"}}}}}
	data := BuildSpdx(&model.ScanTask{Modules: []model.Module{{ModuleName: "fixture:root", ModuleVersion: "1", PackageManager: "maven", MavenPackaging: assessment}}})
	var document struct {
		Annotations []struct {
			Comment string `json:"comment"`
		} `json:"annotations"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	if len(document.Annotations) != 1 || !strings.HasPrefix(document.Annotations[0].Comment, model.MavenPackagingAnnotation) || strings.Contains(document.Annotations[0].Comment, "scan degraded") {
		t.Fatalf("packaging evidence conflated with dependency coverage: %s", data)
	}
	var evidence struct {
		Module     string               `json:"module"`
		Assessment model.MavenPackaging `json:"assessment"`
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(document.Annotations[0].Comment, model.MavenPackagingAnnotation)), &evidence); err != nil {
		t.Fatal(err)
	}
	if evidence.Module != "fixture:root" || !reflect.DeepEqual(evidence.Assessment, *assessment) {
		t.Fatalf("packaging evidence lost: %+v", evidence)
	}
}

func TestComponentName(t *testing.T) {
	cases := []struct {
		component model.Component
		want      string
	}{
		{model.Component{CompName: "com.google.guava:guava", EcoRepo: model.EcoRepo{Ecosystem: "maven"}}, "guava"},
		{model.Component{CompName: "guava", EcoRepo: model.EcoRepo{Ecosystem: "maven"}}, "guava"},
		{model.Component{CompName: "lodash", EcoRepo: model.EcoRepo{Ecosystem: "npm"}}, "lodash"},
		{model.Component{CompName: "@angular/core", EcoRepo: model.EcoRepo{Ecosystem: "npm"}}, "@angular/core"},
	}
	for _, c := range cases {
		if got := componentName(c.component); got != c.want {
			t.Errorf("componentName(%+v) = %q, want %q", c.component, got, c.want)
		}
	}
}

func TestUnmappedEcosystems(t *testing.T) {
	nodes := []model.Component{
		{CompName: "guava", EcoRepo: model.EcoRepo{Ecosystem: "maven"}},
		{CompName: "lodash", EcoRepo: model.EcoRepo{Ecosystem: "npm"}},
		{CompName: "@ohos/hypium", EcoRepo: model.EcoRepo{Ecosystem: "ohpm"}},
		{CompName: "@ohos/axios", EcoRepo: model.EcoRepo{Ecosystem: "ohpm"}},
		// A component without a name is skipped: there is nothing to identify.
		{EcoRepo: model.EcoRepo{Ecosystem: "ohpm"}},
	}

	ecosystems, count := unmappedEcosystems(nodes)
	if count != 2 {
		t.Fatalf("count = %d, want 2", count)
	}
	if len(ecosystems) != 1 || ecosystems[0] != "ohpm" {
		t.Errorf("ecosystems = %v, want [ohpm]", ecosystems)
	}

	// A fully mapped graph reports nothing, which keeps the annotation out of
	// ordinary documents.
	if ecos, n := unmappedEcosystems(nodes[:2]); n != 0 || ecos != nil {
		t.Errorf("mapped graph reported %v/%d, want nil/0", ecos, n)
	}
}

func TestSpdxReportsPackagesWithoutPURL(t *testing.T) {
	task := &model.ScanTask{Modules: []model.Module{{Dependencies: []model.DependencyItem{{
		Component: model.Component{CompName: "@ohos/hypium", CompVersion: "1.0.6", EcoRepo: model.EcoRepo{Ecosystem: "ohpm"}},
	}}}}}
	var document struct {
		Packages    []map[string]any `json:"packages"`
		Annotations []struct {
			Comment string `json:"comment"`
		} `json:"annotations"`
	}
	if err := json.Unmarshal(BuildSpdx(task), &document); err != nil {
		t.Fatal(err)
	}
	if len(document.Packages) != 1 {
		t.Fatalf("got %d packages, want 1", len(document.Packages))
	}
	for _, ref := range document.Packages[0]["externalRefs"].([]any) {
		if ref.(map[string]any)["referenceType"] == "purl" {
			t.Fatal("unmapped ecosystem unexpectedly received a purl")
		}
	}
	if len(document.Annotations) != 1 || !strings.Contains(document.Annotations[0].Comment, "no package-url type") || !strings.Contains(document.Annotations[0].Comment, "vulnerabilities cannot be reported") {
		t.Fatalf("missing consumer warning annotation: %+v", document.Annotations)
	}
}

func TestBuildSpdxPreservesDirectDependencyRoots(t *testing.T) {
	directA := model.Component{CompName: "direct-a", CompVersion: "1.0", EcoRepo: model.EcoRepo{Ecosystem: "npm"}}
	directB := model.Component{CompName: "direct-b", CompVersion: "2.0", EcoRepo: model.EcoRepo{Ecosystem: "npm"}}
	transitiveA := model.Component{CompName: "transitive-a", CompVersion: "3.0", EcoRepo: model.EcoRepo{Ecosystem: "npm"}}
	transitiveB := model.Component{CompName: "transitive-b", CompVersion: "4.0", EcoRepo: model.EcoRepo{Ecosystem: "npm"}}
	task := &model.ScanTask{Modules: []model.Module{{Dependencies: []model.DependencyItem{
		{
			Component:          directA,
			DependencyRelation: model.DependencyRelationDirect,
			Dependencies: []model.DependencyItem{{
				Component:          transitiveA,
				DependencyRelation: model.DependencyRelationTransitive,
				Dependencies: []model.DependencyItem{{
					Component:          transitiveB,
					DependencyRelation: model.DependencyRelationTransitive,
				}},
			}},
		},
		{Component: directB, DependencyRelation: model.DependencyRelationDirect},
	}}}}

	var document struct {
		Packages []struct {
			ID   string `json:"SPDXID"`
			Name string `json:"name"`
		} `json:"packages"`
		Relationships []struct {
			From string `json:"spdxElementId"`
			To   string `json:"relatedSpdxElement"`
			Type string `json:"relationshipType"`
		} `json:"relationships"`
		DocumentDescribes []string `json:"documentDescribes"`
	}
	if err := json.Unmarshal(BuildSpdx(task), &document); err != nil {
		t.Fatal(err)
	}
	packageIDs := make(map[string]string, len(document.Packages))
	for _, pkg := range document.Packages {
		packageIDs[pkg.Name] = pkg.ID
	}
	want := map[string]bool{
		"SPDXRef-DOCUMENT->" + packageIDs["direct-a"]:                  true,
		"SPDXRef-DOCUMENT->" + packageIDs["direct-b"]:                  true,
		packageIDs["direct-a"] + "->" + packageIDs["transitive-a"]:     true,
		packageIDs["transitive-a"] + "->" + packageIDs["transitive-b"]: true,
	}
	if len(document.Relationships) != len(want) {
		t.Fatalf("got %d relationships, want %d: %+v", len(document.Relationships), len(want), document.Relationships)
	}
	for _, relationship := range document.Relationships {
		if relationship.Type != "DEPENDS_ON" {
			t.Errorf("relationship type = %q, want DEPENDS_ON", relationship.Type)
		}
		delete(want, relationship.From+"->"+relationship.To)
	}
	if len(want) != 0 {
		t.Errorf("missing dependency relationships: %v", want)
	}
	if len(document.DocumentDescribes) != 0 {
		t.Errorf("documentDescribes = %v, should not misidentify a dependency as the project root", document.DocumentDescribes)
	}
}

func TestBuildSpdxDescribesGoProjectAndKeepsModuleScopes(t *testing.T) {
	root := model.DependencyItem{
		Component:          model.Component{CompName: "example.test/app", EcoRepo: model.EcoRepo{Ecosystem: "go"}},
		DependencyRelation: model.DependencyRelationDirect,
		Dependencies: []model.DependencyItem{
			{
				Component:          model.Component{CompName: "example.test/direct-a", CompVersion: "v1.0.0", EcoRepo: model.EcoRepo{Ecosystem: "go"}},
				DependencyRelation: model.DependencyRelationDirect,
				Dependencies: []model.DependencyItem{{
					Component:          model.Component{CompName: "example.test/transitive", CompVersion: "v2.0.0", EcoRepo: model.EcoRepo{Ecosystem: "go"}},
					DependencyRelation: model.DependencyRelationTransitive,
				}},
			},
			{Component: model.Component{CompName: "example.test/direct-b", CompVersion: "v1.1.0", EcoRepo: model.EcoRepo{Ecosystem: "go"}}, DependencyRelation: model.DependencyRelationDirect},
		},
	}
	indirect := model.DependencyItem{
		Component:          model.Component{CompName: "example.test/indirect", CompVersion: "v3.0.0", EcoRepo: model.EcoRepo{Ecosystem: "go"}},
		DependencyRelation: model.DependencyRelationTransitive,
	}
	task := &model.ScanTask{Modules: []model.Module{{
		PackageManager: "gomod",
		ModuleName:     "example.test/app",
		Dependencies:   []model.DependencyItem{root, indirect},
	}}}

	var document struct {
		Packages []struct {
			ID           string `json:"SPDXID"`
			ExternalRefs []struct {
				Type    string `json:"referenceType"`
				Locator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
		Relationships []struct {
			From string `json:"spdxElementId"`
			To   string `json:"relatedSpdxElement"`
			Type string `json:"relationshipType"`
		} `json:"relationships"`
	}
	if err := json.Unmarshal(BuildSpdx(task), &document); err != nil {
		t.Fatal(err)
	}
	packageIDs := make(map[string]string, len(document.Packages))
	for _, pkg := range document.Packages {
		for _, ref := range pkg.ExternalRefs {
			if ref.Type == "purl" {
				packageIDs[ref.Locator] = pkg.ID
			}
		}
	}
	rootID := packageIDs["pkg:golang/example.test/app"]
	if rootID == "" || len(packageIDs) != 5 {
		t.Fatalf("project/package inventory = %#v", packageIDs)
	}
	want := map[string]bool{
		"SPDXRef-DOCUMENT->" + rootID + ":DESCRIBES":                                                                                           true,
		rootID + "->" + packageIDs["pkg:golang/example.test/direct-a@v1.0.0"] + ":DEPENDS_ON":                                                  true,
		rootID + "->" + packageIDs["pkg:golang/example.test/direct-b@v1.1.0"] + ":DEPENDS_ON":                                                  true,
		packageIDs["pkg:golang/example.test/direct-a@v1.0.0"] + "->" + packageIDs["pkg:golang/example.test/transitive@v2.0.0"] + ":DEPENDS_ON": true,
	}
	for _, relationship := range document.Relationships {
		key := relationship.From + "->" + relationship.To + ":" + relationship.Type
		if !want[key] {
			t.Errorf("unexpected SPDX relationship %s", key)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Errorf("missing SPDX relationships: %v", want)
	}
}

// TestBuildSpdxDescribesEveryGoModuleRoot verifies roots and scopes across multiple Go modules.
func TestBuildSpdxDescribesEveryGoModuleRoot(t *testing.T) {
	makeComponent := func(name, version string, relation model.DependencyRelation) model.DependencyItem {
		return model.DependencyItem{
			Component:          model.Component{CompName: name, CompVersion: version, EcoRepo: model.EcoRepo{Ecosystem: "go"}},
			DependencyRelation: relation,
		}
	}
	rootA := makeComponent("example.test/module-a", "", model.DependencyRelationDirect)
	directA := makeComponent("example.test/direct-a", "v1.0.0", model.DependencyRelationDirect)
	transitiveA := makeComponent("example.test/transitive-a", "v2.0.0", model.DependencyRelationTransitive)
	directA.Dependencies = []model.DependencyItem{transitiveA}
	rootA.Dependencies = []model.DependencyItem{directA}
	rootB := makeComponent("example.test/module-b", "", model.DependencyRelationDirect)
	directB := makeComponent("example.test/direct-b", "v3.0.0", model.DependencyRelationDirect)
	rootB.Dependencies = []model.DependencyItem{directB}
	indirectA := makeComponent("example.test/indirect-a", "v4.0.0", model.DependencyRelationTransitive)
	indirectB := makeComponent("example.test/indirect-b", "v5.0.0", model.DependencyRelationTransitive)
	task := &model.ScanTask{Modules: []model.Module{
		{PackageManager: "gomod", ModuleName: "example.test/module-a", Dependencies: []model.DependencyItem{rootA, indirectA}},
		{PackageManager: "gomod", ModuleName: "example.test/module-b", Dependencies: []model.DependencyItem{rootB, indirectB}},
	}}

	var document struct {
		Packages []struct {
			ID           string `json:"SPDXID"`
			ExternalRefs []struct {
				Type    string `json:"referenceType"`
				Locator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
		Relationships []struct {
			From string `json:"spdxElementId"`
			To   string `json:"relatedSpdxElement"`
			Type string `json:"relationshipType"`
		} `json:"relationships"`
	}
	if err := json.Unmarshal(BuildSpdx(task), &document); err != nil {
		t.Fatal(err)
	}
	packageIDs := make(map[string]string, len(document.Packages))
	for _, pkg := range document.Packages {
		for _, ref := range pkg.ExternalRefs {
			if ref.Type == "purl" {
				packageIDs[ref.Locator] = pkg.ID
			}
		}
	}
	wantRelationships := map[string]bool{
		"SPDXRef-DOCUMENT->" + packageIDs["pkg:golang/example.test/module-a"] + ":DESCRIBES":                                                     true,
		"SPDXRef-DOCUMENT->" + packageIDs["pkg:golang/example.test/module-b"] + ":DESCRIBES":                                                     true,
		packageIDs["pkg:golang/example.test/module-a"] + "->" + packageIDs["pkg:golang/example.test/direct-a@v1.0.0"] + ":DEPENDS_ON":            true,
		packageIDs["pkg:golang/example.test/module-b"] + "->" + packageIDs["pkg:golang/example.test/direct-b@v3.0.0"] + ":DEPENDS_ON":            true,
		packageIDs["pkg:golang/example.test/direct-a@v1.0.0"] + "->" + packageIDs["pkg:golang/example.test/transitive-a@v2.0.0"] + ":DEPENDS_ON": true,
	}
	if len(packageIDs) != 7 {
		t.Fatalf("package inventory = %#v, want two roots, two direct, one transitive and two indirect packages", packageIDs)
	}
	for _, relationship := range document.Relationships {
		key := relationship.From + "->" + relationship.To + ":" + relationship.Type
		if !wantRelationships[key] {
			t.Errorf("unexpected SPDX relationship %s", key)
		}
		delete(wantRelationships, key)
	}
	if len(wantRelationships) != 0 {
		t.Errorf("missing SPDX relationships: %v", wantRelationships)
	}
}

func TestBuildSpdxPreservesDifferentVersionsOfSamePackage(t *testing.T) {
	task := &model.ScanTask{Modules: []model.Module{{Dependencies: []model.DependencyItem{
		{Component: model.Component{CompName: "aiohttp", CompVersion: "3.14.4", EcoRepo: model.EcoRepo{Ecosystem: "pypi"}}},
		{Component: model.Component{CompName: "aiohttp", CompVersion: "3.8.0", EcoRepo: model.EcoRepo{Ecosystem: "pypi"}}},
	}}}}
	var document struct {
		Packages []struct {
			Name         string `json:"name"`
			Version      string `json:"versionInfo"`
			ExternalRefs []struct {
				Type     string `json:"referenceType"`
				Location string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(BuildSpdx(task), &document); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"pkg:pypi/aiohttp@3.14.4": false, "pkg:pypi/aiohttp@3.8.0": false}
	for _, pkg := range document.Packages {
		if pkg.Name != "aiohttp" {
			continue
		}
		for _, ref := range pkg.ExternalRefs {
			if ref.Type == "purl" {
				if _, ok := want[ref.Location]; ok {
					want[ref.Location] = true
				}
			}
		}
	}
	for purl, found := range want {
		if !found {
			t.Errorf("SPDX did not preserve component %s", purl)
		}
	}
}
