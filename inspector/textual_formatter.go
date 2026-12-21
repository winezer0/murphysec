package inspector

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/winezer0/murphysec/v3/env"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/utils/must"
)

type DependencyGraph struct {
	nodes     []model.Component
	nodeIndex map[model.Component]int
	edges     map[[2]int]struct{}
}

func (d *DependencyGraph) indexOf(component model.Component) int {
	// Declaration provenance belongs to evidence, not artifact identity. Two
	// paths selecting the same artifact must converge on one graph node.
	identity := component
	identity.DeclaredVersion, identity.VersionSource = "", ""
	if identity.Ecosystem == "maven" && identity.MavenType == "jar" {
		identity.MavenType = ""
	}
	if i, ok := d.nodeIndex[identity]; ok {
		return i
	}
	i := len(d.nodes)
	d.nodeIndex[identity] = i
	d.nodes = append(d.nodes, component)
	return i
}

func (d *DependencyGraph) putEdge(from, to model.Component) {
	var fromIndex = d.indexOf(from)
	var toIndex = d.indexOf(to)
	d.edges[[2]int{fromIndex, toIndex}] = struct{}{}
}

func (d *DependencyGraph) _visit(parent model.Component, dep model.DependencyItem) {
	d.putEdge(parent, dep.Component)
	for _, it := range dep.Dependencies {
		d._visit(dep.Component, it)
	}
}

// BuildSpdx renders the dependency graph as an SPDX 2.3 JSON document.
func BuildSpdx(task *model.ScanTask) []byte {
	return BuildSpdxWithNotes(task, nil)
}

// BuildSpdxWithNotes is BuildSpdx plus document-level annotations.
//
// SPDX has no field for "this scan was degraded", but that is exactly the kind
// of caveat a consumer of an SBOM needs: a graph produced by the fallback
// resolver is incomplete, and an incomplete graph under-reports
// vulnerabilities. Notes are written as document annotations so they survive
// alongside the data instead of being lost on stderr.
func BuildSpdxWithNotes(task *model.ScanTask, notes []string) []byte {
	var g = DependencyGraph{
		nodes:     nil,
		nodeIndex: make(map[model.Component]int),
		edges:     make(map[[2]int]struct{}),
	}
	var directNodes = make(map[int]struct{})
	var projectRoots = make(map[int]struct{})
	for _, module := range task.Modules {
		moduleRoot := -1
		if module.Project != nil {
			// A source module and that artifact consumed by another module
			// may have different effective children after version mediation.
			// Keep their SPDX roles separate even when their PURLs coincide.
			moduleRoot = len(g.nodes)
			g.nodes = append(g.nodes, *module.Project)
			projectRoots[moduleRoot] = struct{}{}
		}
		for index, it := range module.Dependencies {
			componentIndex := g.indexOf(it.Component)
			if isGoModuleRoot(module, index, it) {
				// Go's static module graph wraps declared dependencies beneath a
				// versionless node for the main module. In SPDX that node describes
				// the project; its children, not the wrapper or flattened indirect
				// modules, are the project's direct dependencies.
				projectRoots[componentIndex] = struct{}{}
				for _, dependency := range it.Dependencies {
					g._visit(it.Component, dependency)
				}
				continue
			}
			// Other inspectors already expose direct dependencies at the module
			// boundary. Honor an explicit transitive relation when present.
			if module.Project != nil && it.DependencyRelation != model.DependencyRelationTransitive {
				g.edges[[2]int{moduleRoot, componentIndex}] = struct{}{}
			}
			if module.Project == nil && it.DependencyRelation != model.DependencyRelationTransitive {
				directNodes[componentIndex] = struct{}{}
			}
			for _, dependency := range it.Dependencies {
				g._visit(it.Component, dependency)
			}
		}
	}

	var packages = make([]any, 0)
	for i, node := range g.nodes {
		var m = map[string]any{
			"SPDXID":       fmt.Sprint("SPDXRef-package-", i),
			"name":         componentName(node),
			"versionInfo":  node.CompVersion,
			"fileAnalyzed": false,
		}
		provenance, err := json.Marshal(map[string]string{"declared_version": node.DeclaredVersion, "version_source": node.VersionSource})
		if err == nil {
			m["comment"] = string(provenance)
		}
		var externalRefs = make([]map[string]any, 0)
		// A native package-manager reference is kept where one exists, but the
		// purl is what actually matters downstream: SBOM consumers such as
		// osv-scanner identify a package by its purl and silently drop
		// packages that have none.
		switch node.Ecosystem {
		case "maven":
			externalRefs = append(externalRefs, map[string]any{
				"referenceCategory": "PACKAGE-MANAGER",
				"referenceLocator":  node.CompName + ":" + node.CompVersion,
				"referenceType":     "maven-central",
			})
		case "npm":
			externalRefs = append(externalRefs, map[string]any{
				"referenceCategory": "PACKAGE-MANAGER",
				"referenceLocator":  node.CompName + "@" + node.CompVersion,
				"referenceType":     "npm",
			})
		}
		if purl := componentPURL(node); purl != "" {
			externalRefs = append(externalRefs, map[string]any{
				"referenceCategory": "PACKAGE-MANAGER",
				"referenceLocator":  purl,
				"referenceType":     "purl",
			})
		}
		externalRefs = append(externalRefs, map[string]any{
			"referenceCategory": "PACKAGE-MANAGER",
			"referenceLocator":  base64.StdEncoding.EncodeToString(must.A(json.Marshal(node))),
			"referenceType":     "murphyjson",
		})
		if len(externalRefs) != 0 {
			m["externalRefs"] = externalRefs
		}
		packages = append(packages, m)
	}
	var relationships = make([]any, 0)
	var rootIndexes = make([]int, 0, len(projectRoots))
	for index := range projectRoots {
		rootIndexes = append(rootIndexes, index)
	}
	sort.Ints(rootIndexes)
	for _, index := range rootIndexes {
		relationships = append(relationships, map[string]any{
			"relationshipType":   "DESCRIBES",
			"spdxElementId":      "SPDXRef-DOCUMENT",
			"relatedSpdxElement": fmt.Sprint("SPDXRef-package-", index),
		})
	}
	// g.edges is a map, so iterating it directly emitted the relationships in a
	// different order on every run. Two SBOMs of the same, unchanged project
	// then differed only by that order, which turns any diff-based drift check
	// into noise. Sort by (from, to) to keep the document stable.
	var edges = make([][2]int, 0, len(g.edges))
	for edge := range g.edges {
		edges = append(edges, edge)
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i][0] != edges[j][0] {
			return edges[i][0] < edges[j][0]
		}
		return edges[i][1] < edges[j][1]
	})
	var directIndexes = make([]int, 0, len(directNodes))
	for index := range directNodes {
		directIndexes = append(directIndexes, index)
	}
	sort.Ints(directIndexes)
	for _, index := range directIndexes {
		relationships = append(relationships, map[string]any{
			"relationshipType":   "DEPENDS_ON",
			"spdxElementId":      "SPDXRef-DOCUMENT",
			"relatedSpdxElement": fmt.Sprint("SPDXRef-package-", index),
		})
	}
	for _, ints := range edges {
		var from = ints[0]
		var to = ints[1]
		relationships = append(relationships, map[string]any{
			"relationshipType":   "DEPENDS_ON",
			"spdxElementId":      fmt.Sprint("SPDXRef-package-", from),
			"relatedSpdxElement": fmt.Sprint("SPDXRef-package-", to),
		})
	}
	var spdx = map[string]any{
		"SPDXID":      "SPDXRef-DOCUMENT",
		"spdxVersion": "SPDX-2.3",
		"creationInfo": map[string]any{
			"created":  time.Now().UTC().Format(time.RFC3339),
			"creators": []string{"Tool: murphysec-cli"},
		},
		"name":        env.SpdxName,
		"dataLicense": "CC0-1.0",
		// documentNamespace is required by SPDX 2.3 and must be unique per
		// document; without it a strict validator rejects the file even though
		// tolerant consumers such as osv-scanner accept it.
		"documentNamespace": fmt.Sprintf("https://murphysec.com/spdx/%s-%d", env.SpdxName, time.Now().UnixNano()),
		"packages":          packages,
		"relationships":     relationships,
	}
	// Annotations carry what the SPDX schema has no field for: a degraded scan
	// and packages a consumer will not be able to identify.
	var annotations []map[string]any
	addAnnotation := func(comment string) {
		annotations = append(annotations, map[string]any{
			"annotationDate": time.Now().UTC().Format(time.RFC3339),
			"annotationType": "OTHER",
			"annotator":      "Tool: murphysec-cli",
			"comment":        comment,
		})
	}
	if len(notes) > 0 {
		addAnnotation("scan degraded (" + strings.Join(notes, ", ") +
			"): the dependency graph may be incomplete, so vulnerabilities may be under-reported")
	}
	if ecosystems, count := unmappedEcosystems(g.nodes); count > 0 {
		addAnnotation(fmt.Sprintf(
			"%d package(s) from ecosystem(s) %s have no package-url type and therefore no purl; "+
				"SBOM consumers will drop them, so their vulnerabilities cannot be reported",
			count, strings.Join(ecosystems, ", ")))
	}
	if len(annotations) > 0 {
		spdx["annotations"] = annotations
	}
	data, e := json.MarshalIndent(spdx, "", "  ")
	if e != nil {
		panic("marshal spdx failed: " + e.Error())
	}
	return data
}

func isGoModuleRoot(module model.Module, index int, dependency model.DependencyItem) bool {
	return module.PackageManager == "gomod" && index == 0 && module.ModuleName != "" &&
		dependency.CompName == module.ModuleName && dependency.CompVersion == "" &&
		strings.EqualFold(dependency.Ecosystem, "go")
}

// purlTypeByEcosystem maps a murphysec ecosystem identifier onto a package-url
// type (https://github.com/package-url/purl-spec).
//
// Two different ecosystems may share a purl type: rebar3 and mix both publish
// to Hex, so Erlang packages use pkg:hex.
//
// An ecosystem is listed here only if package-url defines a type for it.
// Inventing a type for an ecosystem that has none is worse than omitting the
// purl: a consumer would look it up in a namespace nobody else understands.
//
// Whether OSV can actually match a purl is a separate question, answered by
// https://ossf.github.io/osv-schema/#defined-ecosystems. A valid purl for an
// ecosystem OSV does not cover (cpan, luarocks, cocoapods) is still the correct
// metadata; it simply finds nothing.
var purlTypeByEcosystem = map[string]string{
	"maven":     "maven",
	"npm":       "npm",
	"pypi":      "pypi",
	"go":        "golang",
	"nuget":     "nuget",
	"composer":  "composer",
	"cargo":     "cargo",
	"bundler":   "gem",
	"pubspec":   "pub",
	"conan":     "conan",
	"cocoapods": "cocoapods",
	"luarocks":  "luarocks",
	"cran":      "cran",
	"hex":       "hex",
	// rebar3 is the Erlang build tool; its packages come from Hex.
	"rebar": "hex",
	// CPAN. The purl name is the distribution name, which for the modules
	// murphysec reads from META.json is the module name itself.
	"perl": "cpan",
	// Swift Package Manager. No inspector emits this today (renv used to
	// mislabel itself as spm); the mapping is correct if one is added.
	"spm": "swift",
}

// componentPURL builds the package URL of a component, or "" when its
// ecosystem has no purl type.
func componentPURL(node model.Component) string {
	typ, ok := purlTypeByEcosystem[strings.ToLower(node.Ecosystem)]
	if !ok || typ == "" || node.CompName == "" {
		return ""
	}

	var namespace, name string
	switch typ {
	case "maven":
		// Maven coordinates are "groupId:artifactId". A purl expresses that as
		// namespace/name, so the colon becomes a slash.
		group, artifact, found := strings.Cut(node.CompName, ":")
		if !found {
			name = url.PathEscape(node.CompName)
			break
		}
		namespace = url.PathEscape(group)
		name = url.PathEscape(artifact)
	case "npm":
		// Scoped packages are "@scope/name". The purl spec wants the scope as a
		// namespace with the leading '@' percent-encoded.
		if strings.HasPrefix(node.CompName, "@") {
			scope, pkg, found := strings.Cut(strings.TrimPrefix(node.CompName, "@"), "/")
			if found {
				namespace = "%40" + url.PathEscape(scope)
				name = url.PathEscape(pkg)
				break
			}
		}
		name = url.PathEscape(node.CompName)
	case "swift":
		// Swift package identities are repository paths, and the spec keeps the
		// host and owner in the namespace:
		//   github.com/Alamofire/Alamofire -> namespace github.com/Alamofire,
		//   name Alamofire.
		if i := strings.LastIndex(node.CompName, "/"); i > 0 {
			namespace = escapePURLPath(node.CompName[:i])
			name = url.PathEscape(node.CompName[i+1:])
			break
		}
		name = url.PathEscape(node.CompName)
	default:
		// Multi-segment names such as Go module paths keep their slashes: the
		// last segment becomes the name and the rest the namespace only for
		// some types, so the whole path is escaped segment by segment.
		name = escapePURLPath(node.CompName)
	}

	var b strings.Builder
	b.WriteString("pkg:")
	b.WriteString(typ)
	b.WriteString("/")
	if namespace != "" {
		b.WriteString(namespace)
		b.WriteString("/")
	}
	b.WriteString(name)
	if node.CompVersion != "" {
		b.WriteString("@")
		b.WriteString(escapePURLPath(node.CompVersion))
	}
	if typ == "maven" {
		qualifiers := url.Values{}
		if node.MavenClassifier != "" {
			qualifiers.Set("classifier", node.MavenClassifier)
		}
		if node.MavenType != "" && node.MavenType != "jar" {
			qualifiers.Set("type", node.MavenType)
		}
		if len(qualifiers) > 0 {
			b.WriteString("?")
			b.WriteString(strings.ReplaceAll(qualifiers.Encode(), "+", "%20"))
		}
	}
	return b.String()
}

// escapePURLPath percent-encodes each slash-separated segment of a purl,
// leaving the separators intact.
func escapePURLPath(s string) string {
	parts := strings.Split(s, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

// componentName is the package name as the ecosystem spells it. Maven carries
// "groupId:artifactId" in CompName; SPDX wants the name on its own, with the
// group expressed through the purl namespace instead.
func componentName(node model.Component) string {
	if strings.EqualFold(node.Ecosystem, "maven") {
		if _, artifact, found := strings.Cut(node.CompName, ":"); found {
			return artifact
		}
	}
	return node.CompName
}

// unmappedEcosystems reports the ecosystems whose packages were exported
// without a purl, together with the package count.
//
// Such a package cannot be identified by an SBOM consumer. osv-scanner counts
// it in "found N packages", then logs
//
//	Filtered N local/unscannable package/s from the scan.
//
// and returns an empty results array with exit status 0. The report looks clean
// without having checked anything, so the gap is surfaced as a document
// annotation instead of being left implicit.
//
// Ecosystems are returned sorted so the annotation is stable across runs.
func unmappedEcosystems(nodes []model.Component) ([]string, int) {
	counts := make(map[string]int)
	for _, node := range nodes {
		if node.CompName == "" {
			continue
		}
		if typ, ok := purlTypeByEcosystem[strings.ToLower(node.Ecosystem)]; ok && typ != "" {
			continue
		}
		ecosystem := node.Ecosystem
		if ecosystem == "" {
			ecosystem = "(unset)"
		}
		counts[ecosystem]++
	}
	if len(counts) == 0 {
		return nil, 0
	}
	ecosystems := make([]string, 0, len(counts))
	total := 0
	for ecosystem, n := range counts {
		ecosystems = append(ecosystems, ecosystem)
		total += n
	}
	sort.Strings(ecosystems)
	return ecosystems, total
}
