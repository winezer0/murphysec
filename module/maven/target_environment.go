package maven

import (
	"context"
	"fmt"
	"strings"

	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/scago/inventory"
	"github.com/winezer0/scago/versionaudit/mavenversion"
)

const (
	targetConditionJDK             = "jdk"
	targetConditionOS              = "os"
	targetConditionFile            = "file"
	targetConditionEnvironment     = "environment"
	unknownTargetActivationMessage = "profile %q in %s has unresolved target activation condition(s): %s"
)

type targetEnvironmentKey struct{}

// WithTargetEnvironment freezes explicit target settings for a resolver. Empty
// fields stay unknown and must never be inferred from the scanning machine.
func WithTargetEnvironment(ctx context.Context, environment inventory.MavenEnvironment) context.Context {
	return context.WithValue(ctx, targetEnvironmentKey{}, environment.Clone())
}

func targetActivationUnknowns(a gopom.Activation, environment inventory.MavenEnvironment) []string {
	var conditions []string
	if _, known := mavenversion.MatchJDK(a.JDK, environment.JDK); a.JDK != "" && !known {
		conditions = append(conditions, targetConditionJDK)
	}
	for _, field := range []struct{ name, value string }{{mavenversion.OSName, a.OS.Name}, {mavenversion.OSFamily, a.OS.Family}, {mavenversion.OSArch, a.OS.Arch}, {mavenversion.OSVersion, a.OS.Version}} {
		if _, known := mavenversion.MatchOS(environment.OS, field.name, field.value); field.value != "" && !known {
			conditions = append(conditions, targetConditionOS)
			break
		}
	}
	if a.File.Exists != "" || a.File.Missing != "" {
		conditions = append(conditions, targetConditionFile)
	}
	name := strings.TrimPrefix(a.Property.Name, "!")
	if _, configured := environment.Properties[name]; strings.HasPrefix(name, "env.") && !configured {
		conditions = append(conditions, targetConditionEnvironment)
	}
	return conditions
}

func targetActivationMatches(a gopom.Activation, target inventory.MavenEnvironment) bool {
	for _, field := range []struct{ name, value string }{{mavenversion.OSName, a.OS.Name}, {mavenversion.OSFamily, a.OS.Family}, {mavenversion.OSArch, a.OS.Arch}, {mavenversion.OSVersion, a.OS.Version}} {
		if matched, known := mavenversion.MatchOS(target.OS, field.name, field.value); field.value != "" && known && !matched {
			return false
		}
	}
	if matched, known := mavenversion.MatchJDK(a.JDK, target.JDK); a.JDK != "" && known && !matched {
		return false
	}
	name := strings.TrimPrefix(a.Property.Name, "!")
	_, configured := target.Properties[name]
	unknownProperty := strings.HasPrefix(name, "env.") && !configured
	if name != "" && !unknownProperty && !matchesActivationProperty(a.Property, target.Properties) {
		return false
	}
	return a.JDK != "" || name != "" || len(targetActivationUnknowns(a, target)) > 0
}

func selectTargetMavenProfiles(ctx context.Context, project *gopom.Project, pomPath string, target inventory.MavenEnvironment) []gopom.Profile {
	if scenario := mavenversion.ScenarioFrom(ctx); scenario != nil {
		return scenarioMavenProfiles(ctx, project, pomPath, target, scenario)
	}
	if pomPath == "" {
		// Repository models have no source file, but their inherited coordinate
		// still identifies the POM which owns the activation condition.
		coordinate := (UnresolvedPom{Project: project}).Coordinate()
		if coordinate.modelReferenceComplete() {
			pomPath = coordinate.String()
		}
	}
	args := mavenProfileArgs(ctx)
	explicit, disabled, _ := parseMavenProfileArgs(args)
	target.Properties = mavenProfileProperties(ctx, args)
	var active, defaults []gopom.Profile
	definite := false
	for _, profile := range project.Profiles {
		if disabled[profile.ID] {
			continue
		}
		if explicit[profile.ID] {
			active = append(active, profile)
			definite = true
			continue
		}
		if !targetActivationMatches(profile.Activation, target) {
			if profile.Activation.ActiveByDefault {
				defaults = append(defaults, profile)
			}
			continue
		}
		reasons := targetActivationUnknowns(profile.Activation, target)
		if len(reasons) > 0 {
			scanerr.Add(ctx, targetProfileDiagnostic(ctx, project, profile, pomPath, reasons))
		} else {
			definite = true
		}
		active = append(active, profile)
	}
	if !definite {
		active = append(active, defaults...)
	}
	return active
}

func scenarioMavenProfiles(ctx context.Context, project *gopom.Project, path string, target inventory.MavenEnvironment, scenario *mavenversion.Scenario) []gopom.Profile {
	explicit, disabled, _ := parseMavenProfileArgs(mavenProfileArgs(ctx))
	target.Properties = mavenProfileProperties(ctx, mavenProfileArgs(ctx))
	if path == "" {
		path = (UnresolvedPom{Project: project}).Coordinate().String()
	}
	var active, defaults []gopom.Profile
	definite := false
	var suppressors [][]mavenversion.ActivationCondition
	graphDefault := false
	for _, profile := range project.Profiles {
		graphDefault = graphDefault || profile.Activation.ActiveByDefault && profileHasDirectGraphEffects(ctx, profile)
	}
	for _, profile := range project.Profiles {
		if disabled[profile.ID] {
			continue
		}
		if explicit[profile.ID] {
			definite = true
			active = append(active, profile)
			continue
		}
		a := profile.Activation
		name := strings.TrimPrefix(a.Property.Name, "!")
		_, configured := target.Properties[name]
		unknownProperty := strings.HasPrefix(name, "env.") && !configured
		// Known false conditions veto the whole activation before an unknown
		// JDK, OS, file or environment fact can request another native run.
		if name != "" && !unknownProperty && !matchesActivationProperty(a.Property, target.Properties) {
			if a.ActiveByDefault {
				defaults = append(defaults, profile)
			}
			continue
		}
		var conditions []mavenversion.ActivationCondition
		if a.JDK != "" {
			conditions = append(conditions, mavenversion.JDKActivation(a.JDK))
		}
		for _, field := range []struct{ name, value string }{{mavenversion.OSName, a.OS.Name}, {mavenversion.OSFamily, a.OS.Family}, {mavenversion.OSArch, a.OS.Arch}, {mavenversion.OSVersion, a.OS.Version}} {
			if field.value != "" {
				conditions = append(conditions, mavenversion.OSActivation(field.name, field.value))
			}
		}
		if unknownProperty {
			conditions = append(conditions, mavenversion.PropertyActivation(a.Property.Name, a.Property.Value))
		}
		if a.File.Exists != "" {
			conditions = append(conditions, mavenversion.FileActivation(path, a.File.Exists, false))
		}
		if a.File.Missing != "" {
			conditions = append(conditions, mavenversion.FileActivation(path, a.File.Missing, true))
		}
		matches, known := scenario.EvaluateActivation(conditions...)
		unknowns := targetActivationUnknowns(a, target)
		hasActivation := len(conditions) > 0 || name != ""
		if matches && hasActivation {
			suppressors = append(suppressors, conditions)
			definite = definite || known
		}
		if matches && !known {
			if deferredProfileStore(ctx) != nil && !graphDefault && len(profile.Properties.Entries) > 0 && !profileHasDirectGraphEffects(ctx, profile) {
				conditionsCopy := append([]mavenversion.ActivationCondition(nil), conditions...)
				deferredProfileStore(ctx).store(project, profile.ID, conditionsCopy)
				scanerr.Add(ctx, targetProfileDiagnostic(ctx, project, profile, path, unknowns))
			} else if graphDefault || profileAffectsDependencyGraph(ctx, profile) {
				matches = scenario.Activate(conditions...)
			} else {
				// Build-only profiles cannot change this static dependency model.
				// Keep their uncertainty without multiplying identical graphs.
				scanerr.Add(ctx, targetProfileDiagnostic(ctx, project, profile, path, unknowns))
			}
		}
		if a.JDK != "" {
			if matched, certain := scenario.EvaluateActivation(mavenversion.JDKActivation(a.JDK)); certain {
				d := scenario.ProfileDecision(path, profile.ID, a.JDK, matched)
				scanerr.Add(ctx, scanerr.Param{Kind: d.Code, Content: d.Message, POM: d.POM, Profile: d.Profile, Evidence: d.Evidence, UnknownConditions: d.UnknownConditions, Information: d.CoverageImpact == inventory.CoverageNone})
			}
		}
		hasCondition := profile.Activation.JDK != "" || name != "" || len(unknowns) > 0
		if matches && hasCondition {
			active = append(active, profile)
		} else if profile.Activation.ActiveByDefault {
			defaults = append(defaults, profile)
		}
	}
	if !definite {
		if store := deferredProfileStore(ctx); store != nil {
			store.mu.Lock()
			for _, profile := range defaults {
				store.entries[profilePropertyKey{project, profile.ID}] = profileSelection{unless: suppressors}
			}
			store.mu.Unlock()
		}
		active = append(active, defaults...)
	}
	return active
}

func profileAffectsDependencyGraph(ctx context.Context, profile gopom.Profile) bool {
	modules, configured := ctx.Value(moduleDiscoveryKey{}).(bool)
	return len(profile.Dependencies) > 0 || len(profile.DependencyManagement.Dependencies) > 0 ||
		len(profile.Properties.Entries) > 0 || (!configured || modules) && len(profile.Modules) > 0 || len(profile.Repositories) > 0
}

func profileHasDirectGraphEffects(ctx context.Context, profile gopom.Profile) bool {
	modules, configured := ctx.Value(moduleDiscoveryKey{}).(bool)
	return len(profile.Dependencies) > 0 || len(profile.DependencyManagement.Dependencies) > 0 || len(profile.Repositories) > 0 || (!configured || modules) && len(profile.Modules) > 0
}

// targetProfileDiagnostic records uncertainty separately from its coverage
// impact. Properties may be consumed across inheritance, and even a neutral
// Profile may suppress a dependency/property-bearing default sibling.
func targetProfileDiagnostic(ctx context.Context, project *gopom.Project, profile gopom.Profile, path string, unknowns []string) scanerr.Param {
	information := !profileAffectsDependencyGraph(ctx, profile)
	for _, candidate := range project.Profiles {
		if candidate.Activation.ActiveByDefault && profileAffectsDependencyGraph(ctx, candidate) {
			information = false
		}
	}
	return scanerr.Param{Kind: scanerr.KindMavenProfileActivationUnknown, Information: information, POM: path, Profile: profile.ID, UnknownConditions: unknowns, Content: fmt.Sprintf(unknownTargetActivationMessage, profile.ID, path, strings.Join(unknowns, ", "))}
}
