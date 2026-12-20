package maven

import (
	"strings"

	"github.com/winezer0/murphysec/v3/model"
)

const (
	packagingEstimateNote = "Static POM configuration estimate only; no build or archive inspection was performed. Dependency inventory is retained independently."
	packagingUnknownNote  = "Packaging configuration, inheritance, activation or plugin behavior cannot be fully determined statically."
	packagingUnboundNote  = "Plugin is declared without a supported package-phase execution; command-line goal invocation is unknown."
	packagingComplexNote  = "Class filters, minimization, relocation or custom descriptors require additional artifact-level verification."
	packagingVersionNote  = "Plugin version does not establish optional-dependency defaults."
)

func (p *Pom) assessPackaging(dependencies []model.DependencyItem) *model.MavenPackaging {
	assessment := &model.MavenPackaging{Basis: model.PackagingBasisPOM, Packaging: packagingJar, Notes: []string{packagingEstimateNote}}
	if p == nil || p.packaging == nil {
		assessment.Plans = []model.MavenPackagingPlan{{State: model.PackagingUnknown, Notes: []string{packagingUnknownNote}}}
		return assessment
	}
	builder := p.packaging
	resolved := *p
	resolved.properties = newProperties()
	resolved.properties.PutMap(p.properties.m)
	resolved.properties.PutMap(builder.userProperties)
	p = &resolved
	uncertain := builder.uncertain
	assessment.Packaging = p.properties.Resolve(builder.packaging)
	for _, plugin := range builder.plugins {
		uncertain = uncertain || hasPackagingSideEffects(plugin)
		index := packagingPluginIndex(builder.managed, plugin.key())
		if index >= 0 {
			plugin = mergePackagingPlugins([]packagingPlugin{builder.managed[index]}, []packagingPlugin{plugin})[0]
		}
		assessment.Plans = append(assessment.Plans, p.packagingPlans(plugin, dependencies)...)
	}
	if len(assessment.Plans) == 0 {
		state := model.PackagingNotEmbedded
		if assessment.Packaging != packagingJar && assessment.Packaging != packagingPom {
			state = model.PackagingUnknown
		}
		assessment.Plans = []model.MavenPackagingPlan{{State: state, Dependencies: packagingDecisions(dependencies, func(model.DependencyItem) string { return state })}}
	}
	if assessment.Packaging == packagingPom {
		assessment.Plans = []model.MavenPackagingPlan{{State: model.PackagingNotEmbedded}}
	}
	if uncertain || strings.Contains(assessment.Packaging, "${") {
		markPackagingUnknown(assessment.Plans, packagingUnknownNote)
	}
	return assessment
}

func (p *Pom) packagingPlans(plugin packagingPlugin, dependencies []model.DependencyItem) []model.MavenPackagingPlan {
	goal := packagingGoal(plugin.key())
	if goal == "" {
		if hasPackagingSideEffects(plugin) {
			return []model.MavenPackagingPlan{{Plugin: plugin.key(), State: model.PackagingUnknown, Notes: []string{packagingUnknownNote}}}
		}
		return nil
	}
	var plans []model.MavenPackagingPlan
	for _, execution := range plugin.Executions {
		if !containsPackagingGoal(execution.Goals, goal) {
			continue
		}
		config := resolvePackagingNode(mergePackagingConfig(plugin.Configuration, execution.Configuration), p.properties)
		config = p.applyPackagingProperties(plugin.key(), config)
		plan := model.MavenPackagingPlan{Plugin: plugin.key(), Version: p.properties.Resolve(plugin.Version), Goal: goal, Classifier: config.child("classifier").Value, State: model.PackagingConfigured}
		if plugin.key() == bootPlugin {
			plan = applyBootPackagingRule(plan, config, dependencies)
		}
		if config.child("skip").Value == valueTrue || (plugin.key() == assemblyPlugin && config.child("skipAssembly").Value == valueTrue) || execution.Phase == "none" {
			plan.State = model.PackagingSkipped
			plans = append(plans, plan)
			continue
		}
		if execution.Phase != "" && execution.Phase != phasePackage && execution.Phase != "none" {
			plan.State = model.PackagingUnknown
		}
		if config.uncertain {
			plan.State = model.PackagingUnknown
			plan.Notes = append(plan.Notes, packagingUnknownNote)
		}
		if plugin.key() == bootPlugin && config.child("layoutFactory").XMLName.Local != "" {
			plan.State = model.PackagingUnknown
			plan.Notes = append(plan.Notes, packagingVersionNote)
		}
		if hasUnresolvedPackagingVersion(plan.Version) {
			plan.State = model.PackagingUnknown
			plan.Notes = append(plan.Notes, packagingVersionNote)
		}
		plan = estimatePackagingPlan(plan, config, dependencies)
		plans = append(plans, plan)
	}
	if len(plans) == 0 {
		return []model.MavenPackagingPlan{{Plugin: plugin.key(), Version: p.properties.Resolve(plugin.Version), State: model.PackagingUnknown, Notes: []string{packagingUnboundNote}}}
	}
	return plans
}

func packagingGoal(plugin string) string {
	switch plugin {
	case bootPlugin:
		return goalRepackage
	case shadePlugin:
		return goalShade
	case assemblyPlugin:
		return goalAssembly
	default:
		return ""
	}
}

func containsPackagingGoal(goals []string, target string) bool {
	for _, goal := range goals {
		if goal == target {
			return true
		}
	}
	return false
}

func hasPackagingSideEffects(plugin packagingPlugin) bool {
	if plugin.Extensions == valueTrue {
		return true
	}
	if packagingGoal(plugin.key()) != "" {
		return false
	}
	if len(plugin.Executions) == 0 {
		return false
	}
	switch plugin.key() {
	case apachePlugins + ":maven-compiler-plugin", apachePlugins + ":maven-resources-plugin", apachePlugins + ":maven-surefire-plugin", apachePlugins + ":maven-jar-plugin", apachePlugins + ":maven-clean-plugin", apachePlugins + ":maven-install-plugin", apachePlugins + ":maven-deploy-plugin", apachePlugins + ":maven-site-plugin", apachePlugins + ":maven-javadoc-plugin":
		return false
	default:
		return true
	}
}

func estimatePackagingPlan(plan model.MavenPackagingPlan, config packagingNode, dependencies []model.DependencyItem) model.MavenPackagingPlan {
	if plan.State != model.PackagingConfigured {
		return plan
	}
	if plan.Plugin == assemblyPlugin && !simpleDependencyAssembly(config) {
		plan.State = model.PackagingUnknown
		plan.Notes = append(plan.Notes, packagingComplexNote)
		return plan
	}
	if plan.Plugin == shadePlugin && (len(config.child("filters").Children) > 0 || config.child("minimizeJar").Value == valueTrue || len(config.child("relocations").Children) > 0 || config.child("extraArtifacts").XMLName.Local != "" || config.child("extraJars").XMLName.Local != "") {
		plan.State = model.PackagingUnknown
		plan.Notes = append(plan.Notes, packagingComplexNote)
		return plan
	}
	plan.Dependencies = packagingDecisions(dependencies, func(dep model.DependencyItem) string { return packagingDependencyState(plan, config, dep) })
	for _, dep := range plan.Dependencies {
		if dep.State == model.PackagingUnknown {
			plan.State = model.PackagingUnknown
			plan.Notes = append(plan.Notes, packagingUnknownNote)
			break
		}
	}
	return plan
}

func simpleDependencyAssembly(config packagingNode) bool {
	refs := config.child("descriptorRefs").Children
	return len(refs) == 1 && refs[0].Value == "jar-with-dependencies" && len(config.child("descriptors").Children) == 0 && len(config.child("inlineDescriptors").Children) == 0
}

func packagingDecisions(dependencies []model.DependencyItem, decide func(model.DependencyItem) string) []model.MavenPackagingDependency {
	indexes := make(map[model.Component]int)
	var result []model.MavenPackagingDependency
	stack := append([]model.DependencyItem(nil), dependencies...)
	for len(stack) > 0 {
		dep := stack[0]
		stack = stack[1:]
		state := decide(dep)
		if index, exists := indexes[dep.Component]; exists {
			if result[index].State != state {
				result[index].State = model.PackagingUnknown
			}
		} else {
			indexes[dep.Component] = len(result)
			result = append(result, model.MavenPackagingDependency{Component: dep.Component, State: state})
		}
		stack = append(stack, dep.Dependencies...)
	}
	return result
}

func markPackagingUnknown(plans []model.MavenPackagingPlan, note string) {
	for i := range plans {
		if plans[i].State == model.PackagingSkipped {
			continue
		}
		plans[i].State = model.PackagingUnknown
		plans[i].Notes = append(plans[i].Notes, note)
		for j := range plans[i].Dependencies {
			plans[i].Dependencies[j].State = model.PackagingUnknown
		}
	}
}

func hasUnresolvedPackagingVersion(version string) bool {
	return version == "" || strings.Contains(version, "${")
}
