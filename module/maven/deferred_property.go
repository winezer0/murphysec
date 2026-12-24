package maven

import (
	"context"
	"sync"

	"github.com/vifraa/gopom"
	"github.com/winezer0/scago/versionaudit/mavenversion"
)

type deferredProfilesKey struct{}
type profilePropertyKey struct {
	project *gopom.Project
	profile string
}
type profileSelection struct {
	conditions []mavenversion.ActivationCondition
	unless     [][]mavenversion.ActivationCondition
}
type deferredProfiles struct {
	mu      sync.Mutex
	entries map[profilePropertyKey]profileSelection
}

func withDeferredProfiles(ctx context.Context) context.Context {
	return context.WithValue(ctx, deferredProfilesKey{}, &deferredProfiles{entries: map[profilePropertyKey]profileSelection{}})
}
func deferredProfileStore(ctx context.Context) *deferredProfiles {
	s, _ := ctx.Value(deferredProfilesKey{}).(*deferredProfiles)
	return s
}
func (s *deferredProfiles) store(project *gopom.Project, id string, conditions []mavenversion.ActivationCondition) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[profilePropertyKey{project, id}] = profileSelection{conditions: conditions}
}
func (p *properties) putProfile(ctx context.Context, project *gopom.Project, profile gopom.Profile) {
	var selection profileSelection
	if s := deferredProfileStore(ctx); s != nil {
		s.mu.Lock()
		selection = s.entries[profilePropertyKey{project, profile.ID}]
		s.mu.Unlock()
	}
	if len(selection.conditions) == 0 && len(selection.unless) == 0 {
		p.PutMap(profile.Properties.Entries)
		return
	}
	if p.conditional == nil {
		p.conditional = map[string]*mavenversion.ConditionalProperty[string]{}
	}
	for key, value := range profile.Properties.Entries {
		fallback, exists := p.m[key]
		if !exists {
			fallback = "${" + key + "}"
		}
		p.conditional[key] = &mavenversion.ConditionalProperty[string]{Scenario: mavenversion.ScenarioFrom(ctx), Conditions: selection.conditions, Unless: selection.unless, Value: value, Fallback: fallback, Earlier: p.conditional[key]}
		p.m[key] = value
	}
}
func (p *properties) putProperties(source *properties) {
	p.PutMap(source.m)
	if p.conditional == nil {
		p.conditional = map[string]*mavenversion.ConditionalProperty[string]{}
	}
	for key, choice := range source.conditional {
		p.conditional[key] = choice
	}
}
