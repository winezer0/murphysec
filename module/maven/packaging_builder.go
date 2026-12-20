package maven

import (
	"context"
	"strings"

	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/toolver"
)

const (
	packagingJar   = "jar"
	packagingPom   = "pom"
	packagingWar   = "war"
	apachePlugins  = "org.apache.maven.plugins"
	bootPlugin     = "org.springframework.boot:spring-boot-maven-plugin"
	shadePlugin    = apachePlugins + ":maven-shade-plugin"
	assemblyPlugin = apachePlugins + ":maven-assembly-plugin"
	goalRepackage  = "repackage"
	goalShade      = "shade"
	goalAssembly   = "single"
	phasePackage   = "package"
	valueTrue      = "true"
	valueFalse     = "false"
)

type packagingBuilder struct {
	packaging      string
	plugins        []packagingPlugin
	managed        []packagingPlugin
	uncertain      bool
	userProperties map[string]string
}

func (b *packagingBuilder) setUserProperties(ctx context.Context) {
	config := toolver.Get(ctx).Maven
	args := append(append([]string(nil), config.AdditionalPrependArgs...), config.AdditionalArgs...)
	_, _, b.userProperties = parseMavenProfileArgs(args)
}

func profileHasPackaging(pom *UnresolvedPom, id string) bool {
	if pom.packaging == nil {
		return false
	}
	for _, profile := range pom.packaging.Profiles {
		if profile.ID == id {
			return len(profile.Build.Plugins) > 0 || len(profile.Build.Managed) > 0 || len(profile.Build.Extensions) > 0
		}
	}
	return false
}

func newPackagingBuilder() *packagingBuilder { return &packagingBuilder{packaging: packagingJar} }

func (b *packagingBuilder) merge(pom *UnresolvedPom, profiles []gopom.Profile, root bool) {
	if pom.packaging == nil {
		b.uncertain = true
		return
	}
	if root && pom.packaging.Packaging != "" {
		b.packaging = pom.packaging.Packaging
	}
	b.mergeBuild(pom.packaging.Build, root)
	active := make(map[string]bool)
	for _, profile := range profiles {
		active[profile.ID] = true
	}
	for _, profile := range pom.packaging.Profiles {
		if active[profile.ID] {
			b.mergeBuild(profile.Build, root)
		}
	}
}

func (b *packagingBuilder) mergeBuild(build packagingBuild, root bool) {
	b.uncertain = b.uncertain || len(build.Extensions) > 0
	b.managed = mergePackagingPlugins(b.managed, inheritedPlugins(build.Managed, root))
	b.plugins = mergePackagingPlugins(b.plugins, inheritedPlugins(build.Plugins, root))
}

func inheritedPlugins(plugins []packagingPlugin, root bool) []packagingPlugin {
	var result []packagingPlugin
	for _, plugin := range plugins {
		if !root && plugin.Inherited == valueFalse {
			continue
		}
		var executions []packagingExecution
		for _, execution := range plugin.Executions {
			if root || execution.Inherited != valueFalse {
				executions = append(executions, execution)
			}
		}
		plugin.Executions = executions
		result = append(result, plugin)
	}
	return result
}

func (p packagingPlugin) key() string {
	group := p.Group
	if group == "" {
		group = apachePlugins
	}
	return group + ":" + p.Artifact
}

func mergePackagingPlugins(parent, child []packagingPlugin) []packagingPlugin {
	result := append([]packagingPlugin(nil), parent...)
	for _, plugin := range child {
		index := packagingPluginIndex(result, plugin.key())
		if index < 0 {
			result = append(result, plugin)
			continue
		}
		previous := result[index]
		if plugin.Version == "" {
			plugin.Version = previous.Version
		}
		plugin.Configuration = mergePackagingConfig(previous.Configuration, plugin.Configuration)
		plugin.Executions = mergePackagingExecutions(previous.Executions, plugin.Executions)
		result[index] = plugin
	}
	return result
}

func packagingPluginIndex(plugins []packagingPlugin, key string) int {
	for i, plugin := range plugins {
		if plugin.key() == key {
			return i
		}
	}
	return -1
}

func mergePackagingExecutions(parent, child []packagingExecution) []packagingExecution {
	result := append([]packagingExecution(nil), parent...)
	for _, execution := range child {
		index := executionIndex(result, execution.ID)
		if index < 0 {
			result = append(result, execution)
			continue
		}
		previous := result[index]
		if execution.Phase == "" {
			execution.Phase = previous.Phase
		}
		if len(execution.Goals) == 0 {
			execution.Goals = previous.Goals
		}
		execution.Configuration = mergePackagingConfig(previous.Configuration, execution.Configuration)
		result[index] = execution
	}
	return result
}

func executionIndex(executions []packagingExecution, id string) int {
	for i, execution := range executions {
		if execution.ID == id {
			return i
		}
	}
	return -1
}

// Singleton settings can be inherited exactly. Complex inherited lists and DOM
// combine directives are retained as uncertain instead of guessing Maven's DOM
// merger semantics for arbitrary plugin configurations.
func mergePackagingConfig(parent, child packagingNode) packagingNode {
	if child.XMLName.Local == "" {
		return parent
	}
	result := child
	result.Children = append([]packagingNode(nil), child.Children...)
	for _, inherited := range parent.Children {
		dominant := child.child(inherited.XMLName.Local)
		if dominant.XMLName.Local == "" {
			result.Children = append(result.Children, inherited)
			continue
		}
		if len(inherited.Children) > 0 && len(dominant.Children) > 0 {
			result.uncertain = true
		}
	}
	result.uncertain = result.uncertain || parent.uncertain || child.uncertain || len(parent.Attrs) > 0 || len(child.Attrs) > 0
	return result
}

func resolvePackagingNode(node packagingNode, properties *properties) packagingNode {
	node.Value = strings.TrimSpace(properties.Resolve(node.Value))
	node.uncertain = node.uncertain || strings.Contains(node.Value, "${") || len(node.Attrs) > 0
	node.Children = append([]packagingNode(nil), node.Children...)
	for i, child := range node.Children {
		node.Children[i] = resolvePackagingNode(child, properties)
		node.uncertain = node.uncertain || node.Children[i].uncertain
	}
	return node
}
