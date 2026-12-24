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
	if a.OS.Name != "" || a.OS.Family != "" || a.OS.Arch != "" || a.OS.Version != "" {
		conditions = append(conditions, targetConditionOS)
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
			scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenProfileActivationUnknown, POM: pomPath, Profile: profile.ID, UnknownConditions: reasons, Content: fmt.Sprintf(unknownTargetActivationMessage, profile.ID, pomPath, strings.Join(reasons, ", "))})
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
	graphDefault := false
	for _, profile := range project.Profiles {
		graphDefault = graphDefault || profile.Activation.ActiveByDefault && profileAffectsDependencyGraph(profile)
	}
	for _, profile := range project.Profiles {
		if disabled[profile.ID] {
			continue
		}
		if explicit[profile.ID] {
			active = append(active, profile)
			continue
		}
		a := profile.Activation
		matches := true
		if a.JDK != "" {
			matches = scenario.JDK(a.JDK)
			d := scenario.ProfileDecision(path, profile.ID, a.JDK, matches)
			scanerr.Add(ctx, scanerr.Param{Kind: d.Code, Content: d.Message, POM: d.POM, Profile: d.Profile, Evidence: d.Evidence, UnknownConditions: d.UnknownConditions, Information: d.CoverageImpact == inventory.CoverageNone})
			a.JDK = ""
		}
		unknowns := targetActivationUnknowns(a, target)
		if matches && len(unknowns) > 0 {
			if graphDefault || profileAffectsDependencyGraph(profile) {
				matches = scenario.Choose(fmt.Sprintf("profile:%s:%s:%+v", path, profile.ID, a))
			} else {
				// Build-only profiles cannot change this static dependency model.
				// Keep their uncertainty without multiplying identical graphs.
				scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenProfileActivationUnknown, POM: path, Profile: profile.ID, UnknownConditions: unknowns, Content: fmt.Sprintf(unknownTargetActivationMessage, profile.ID, path, strings.Join(unknowns, ", "))})
			}
		}
		name := strings.TrimPrefix(a.Property.Name, "!")
		_, configured := target.Properties[name]
		if name != "" && !(strings.HasPrefix(name, "env.") && !configured) {
			matches = matches && matchesActivationProperty(a.Property, target.Properties)
		}
		hasCondition := profile.Activation.JDK != "" || name != "" || len(unknowns) > 0
		if matches && hasCondition {
			active = append(active, profile)
		} else if profile.Activation.ActiveByDefault {
			defaults = append(defaults, profile)
		}
	}
	if len(active) == 0 {
		return defaults
	}
	return active
}

func profileAffectsDependencyGraph(profile gopom.Profile) bool {
	return len(profile.Dependencies) > 0 || len(profile.DependencyManagement.Dependencies) > 0 ||
		len(profile.Properties.Entries) > 0 || len(profile.Modules) > 0 || len(profile.Repositories) > 0
}
