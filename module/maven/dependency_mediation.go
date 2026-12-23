package maven

import (
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/scanerr"
)

const (
	maxMediationPasses     = 64
	mavenMediationUnstable = "Maven version mediation did not converge; affected versions remain unresolved"
	mavenVersionDiagnostic = "%s: %s:%s:%s:%s"
)

type dependencyMediation struct {
	*versionSelector
	project *Pom
}

// resolve rebuilds from the root when the selected versions change. Every pass
// collects fresh requirements from the selected POMs, so discarded versions
// cannot leave stale descendants or hard constraints in the final graph.
func (m *dependencyMediation) resolve(coordinate Coordinate) *Dependency {
	selected := map[dependencyIdentity]versionChoice{}
	seen := map[string]bool{}
	unstable := map[dependencyIdentity]bool{}
	var retained []scanerr.Param
	var tree *Dependency
	for pass := 0; pass < maxMediationPasses; pass++ {
		ctx := scanerr.WithCtx(m.ctx)
		analyzer := &depAnalyzer{Context: ctx, resolver: m.resolver, logger: logctx.Use(ctx), mediation: m, selected: selected, versionChosen: map[dependencyIdentity]versionChoice{}, requirements: versionRequirements{}}
		tree = analyzer.analyze(coordinate)
		next := m.selectVersions(analyzer.requirements)
		warnings := scanerr.GetAll(ctx)
		retained = retainMediationWarnings(retained, warnings)
		if m.ctx.Err() != nil {
			return tree
		}
		if choicesEqual(analyzer.versionChosen, next) {
			m.report(next, append(retained, warnings...))
			return tree
		}
		for identity, choice := range next {
			if analyzer.versionChosen[identity] != choice {
				unstable[identity] = true
			}
		}
		state := mediationState(next)
		if seen[state] {
			break
		}
		seen[state] = true
		selected = next
	}
	unresolveUnstable(tree, unstable)
	scanerr.Add(m.ctx, scanerr.Param{Kind: scanerr.KindMavenVersionResolution, Content: mavenMediationUnstable})
	m.report(nil, retained)
	return tree
}

func (m *dependencyMediation) selectVersions(requirements versionRequirements) map[dependencyIdentity]versionChoice {
	choices := make(map[dependencyIdentity]versionChoice, len(requirements))
	for identity, items := range requirements {
		if m.ctx.Err() != nil {
			break
		}
		choices[identity] = m.chooseVersion(identity, items)
	}
	return choices
}

func choicesEqual(left, right map[dependencyIdentity]versionChoice) bool {
	if len(left) != len(right) {
		return false
	}
	for identity, choice := range left {
		if other, ok := right[identity]; !ok || choice != other {
			return false
		}
	}
	return true
}

func mediationState(choices map[dependencyIdentity]versionChoice) string {
	var entries []string
	for identity, choice := range choices {
		entries = append(entries, fmt.Sprintf("%q:%q:%q:%q=%q:%t:%q", identity.group, identity.artifact, identity.typ, identity.classifier, choice.version, choice.resolved, choice.issue))
	}
	sort.Strings(entries)
	return strings.Join(entries, "\n")
}

func retainMediationWarnings(retained, warnings []scanerr.Param) []scanerr.Param {
	for _, warning := range warnings {
		if warning.Attached {
			continue
		}
		// Missing POMs and cycles in superseded graphs are not final coverage gaps.
		if warning.Kind != scanerr.KindMavenDependencyCycle && !strings.HasPrefix(warning.Content, strings.TrimSuffix(missingPomMetadata, "%s")) {
			retained = append(retained, warning)
		}
	}
	return retained
}

func (m *dependencyMediation) report(choices map[dependencyIdentity]versionChoice, warnings []scanerr.Param) {
	for identity, choice := range choices {
		if choice.issue != "" {
			warnings = append(warnings, scanerr.Param{Kind: scanerr.KindMavenVersionResolution, Content: fmt.Sprintf(mavenVersionDiagnostic, choice.issue, identity.group, identity.artifact, identity.typ, identity.classifier)})
		}
	}
	var seen []scanerr.Param
	for _, warning := range warnings {
		if !slices.ContainsFunc(seen, func(previous scanerr.Param) bool { return reflect.DeepEqual(previous, warning) }) {
			scanerr.Add(m.ctx, warning)
			seen = append(seen, warning)
		}
	}
}

func unresolveUnstable(tree *Dependency, unstable map[dependencyIdentity]bool) {
	if tree == nil {
		return
	}
	for i := range tree.Children {
		child := &tree.Children[i]
		identity := dependencyIdentity{child.GroupId, child.ArtifactId, child.Type, child.Classifier}
		if unstable[identity] {
			child.Version, child.Children, child.VersionSource = "", nil, model.VersionSourceUnresolved
			continue
		}
		unresolveUnstable(child, unstable)
	}
}
