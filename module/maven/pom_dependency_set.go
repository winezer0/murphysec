package maven

import (
	"fmt"
	"github.com/vifraa/gopom"
	orderedmap "github.com/wk8/go-ordered-map/v2"
	"sort"
	"strings"
)

type pomDependencySet struct {
	m       *orderedmap.OrderedMap[dependencyIdentity, *gopom.Dependency]
	sources map[dependencyIdentity]string
}

func newPomDependencySet() *pomDependencySet {
	return &pomDependencySet{m: orderedmap.New[dependencyIdentity, *gopom.Dependency](), sources: map[dependencyIdentity]string{}}
}

func (p *pomDependencySet) String() string {
	var rs = make([]string, 0, p.m.Len())
	for pair := p.m.Oldest(); pair != nil; pair = pair.Next() {
		rs = append(rs, fmt.Sprintf("%v -> %v", pair.Key, pair.Value))
	}
	return strings.Join(rs, "\n")
}

func (p *pomDependencySet) listAll() []gopom.Dependency {
	var rs []gopom.Dependency
	for pair := p.m.Oldest(); pair != nil; pair = pair.Next() {
		rs = append(rs, *pair.Value)
	}
	return rs
}

func (p *pomDependencySet) mergeProperty(property *properties) {
	entries := p.listAll()
	sources := p.sources
	p.sources = map[dependencyIdentity]string{}
	p.m = orderedmap.New[dependencyIdentity, *gopom.Dependency]()
	for i, entry := range entries {
		entries[i] = (Pom{properties: property}).resolveDependencyProperty(entry)
		p.sources[identityOf(entries[i])] = sources[identityOf(entry)]
	}
	p.mergeAll(entries, true, false)
}

func (p *pomDependencySet) mergeAll(b []gopom.Dependency, override bool, ignoreIfNotExists bool) {
	p.mergeFromSource(b, override, ignoreIfNotExists, "")
}

func (p *pomDependencySet) mergeFromSource(b []gopom.Dependency, override bool, ignoreIfNotExists bool, source string) {
	// Maven normalizes duplicates within one declaration list by retaining
	// the last complete declaration at the first occurrence's position.
	// This differs from field inheritance across parent/child models.
	normalized := orderedmap.New[dependencyIdentity, gopom.Dependency]()
	for _, dependency := range b {
		normalized.Set(identityOf(dependency), dependency)
	}
	for pair := normalized.Oldest(); pair != nil; pair = pair.Next() {
		old, exists := p.m.Get(pair.Key)
		if source != "" && (!exists || old.Version == "" || override && pair.Value.Version != "") {
			p.sources[pair.Key] = source
		}
		p.mergeItem(pair.Value, override, ignoreIfNotExists)
	}
}

// mergeManagement keeps the first repeated BOM import within one source list.
// Maven does not apply ordinary dependency duplicate normalization to imports.
// Parent/child dominance is still handled by mergeAll across source lists.
func (p *pomDependencySet) mergeManagement(dependencies []gopom.Dependency, source string) {
	var declarations []gopom.Dependency
	imports := map[dependencyIdentity]bool{}
	for _, dependency := range dependencies {
		identity := identityOf(dependency)
		if dependency.Scope == scopeImport {
			if imports[identity] {
				continue
			}
			imports[identity] = true
		}
		declarations = append(declarations, dependency)
	}
	p.mergeFromSource(declarations, true, false, source)
}

// importManagement adds complete entries only. BOM imports never fill fields
// of explicit management or of an earlier BOM's winning entry.
func (p *pomDependencySet) importManagement(other *Pom) {
	for _, dependency := range other.ListDependencyManagements() {
		if _, exists := p.m.Get(identityOf(dependency)); !exists {
			p.mergeItem(dependency, false, false)
			p.sources[identityOf(dependency)] = other.depmSet.sources[identityOf(dependency)]
		}
	}
}

// injectManagement is distinct from model inheritance: Maven does not inject
// managed optional into an existing dependency declaration.
func (p *pomDependencySet) injectManagement(management []gopom.Dependency) {
	for _, managed := range management {
		managed.Optional = ""
		p.mergeItem(managed, false, true)
	}
}

func (p *pomDependencySet) mergeItem(b gopom.Dependency, override bool, ignoreIfNotExists bool) {
	// The identity of a dependency is groupId:artifactId:type:classifier, not
	// just the first two segments. A pom may declare the same artifact twice
	// with different types — log4j-core for instance declares log4j-api once as
	// a jar (compile) and once as a test-jar (test). Merging them on
	// group+artifact lets the test-jar's scope overwrite the jar's compile
	// scope, which later marks a real dependency as dev-only.
	k := identityOf(b)
	var a, ok = p.m.Get(k)
	if !ok && ignoreIfNotExists {
		return
	}
	if !ok {
		p.m.Set(k, &b)
		return
	}
	if (b.Version != "" && override) || a.Version == "" {
		a.Version = b.Version
	}
	if (b.Scope != "" && override) || a.Scope == "" {
		a.Scope = b.Scope
	}
	if (b.Optional != "" && override) || a.Optional == "" {
		a.Optional = b.Optional
	}
	a.Exclusions = _mergeExclusions(a.Exclusions, b.Exclusions)
}

func _mergeExclusions(old []gopom.Exclusion, new []gopom.Exclusion) []gopom.Exclusion {
	if len(old) == 0 {
		return new
	}
	if len(new) == 0 {
		return old
	}
	var m = map[gopom.Exclusion]struct{}{}
	for _, it := range old {
		m[it] = struct{}{}
	}
	for _, it := range new {
		m[it] = struct{}{}
	}
	var rs []gopom.Exclusion
	for exclusion := range m {
		rs = append(rs, exclusion)
	}
	sort.Slice(rs, func(i, j int) bool {
		if rs[i].ArtifactID == rs[j].ArtifactID {
			return rs[i].GroupID < rs[j].GroupID
		}
		return rs[i].ArtifactID <= rs[j].ArtifactID
	})
	return rs
}
