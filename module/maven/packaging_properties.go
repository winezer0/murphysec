package maven

import (
	"encoding/xml"
	"strings"
)

func (p *Pom) applyPackagingProperties(plugin string, config packagingNode) packagingNode {
	if plugin != bootPlugin {
		return config
	}
	for _, setting := range []struct{ field, property string }{
		{"skip", "spring-boot.repackage.skip"},
		{"excludeGroupIds", "spring-boot.excludeGroupIds"},
		{"classifier", "spring-boot.repackage.classifier"},
	} {
		if config.child(setting.field).XMLName.Local != "" {
			continue
		}
		value := p.properties.Resolve("${" + setting.property + "}")
		if strings.Contains(value, "${") {
			continue
		}
		config.Children = append(config.Children, packagingNode{XMLName: xml.Name{Local: setting.field}, Value: strings.TrimSpace(value)})
	}
	for _, name := range []string{"includes", "excludes"} {
		if config.child(name).XMLName.Local != "" {
			continue
		}
		value := p.properties.Resolve("${spring-boot." + name + "}")
		if strings.Contains(value, "${") {
			continue
		}
		list, known := bootPropertyArtifacts(name, value)
		config.Children = append(config.Children, list)
		config.uncertain = config.uncertain || !known
	}
	config.uncertain = config.uncertain || !knownBootConfiguration(config)
	return config
}

func bootPropertyArtifacts(name, value string) (packagingNode, bool) {
	list := packagingNode{XMLName: xml.Name{Local: name}}
	if strings.TrimSpace(value) == "" {
		return list, true
	}
	for _, item := range strings.Split(value, ",") {
		parts := strings.Split(strings.TrimSpace(item), ":")
		if len(parts) < 2 || len(parts) > 3 || parts[0] == "" || parts[1] == "" {
			return list, false
		}
		node := packagingNode{XMLName: xml.Name{Local: strings.TrimSuffix(name, "s")}, Children: []packagingNode{
			{XMLName: xml.Name{Local: "groupId"}, Value: parts[0]},
			{XMLName: xml.Name{Local: "artifactId"}, Value: parts[1]},
		}}
		if len(parts) == 3 {
			node.Children = append(node.Children, packagingNode{XMLName: xml.Name{Local: "classifier"}, Value: parts[2]})
		}
		list.Children = append(list.Children, node)
	}
	return list, true
}

func knownBootConfiguration(config packagingNode) bool {
	for _, name := range []string{"skip", bootIncludeOptional, "includeSystemScope", "excludeDevtools", "excludeDockerCompose"} {
		value := config.child(name).Value
		if value != "" && value != valueTrue && value != valueFalse {
			return false
		}
	}
	for _, name := range []string{"includes", "excludes"} {
		for _, item := range config.child(name).Children {
			if item.child("groupId").Value == "" || item.child("artifactId").Value == "" {
				return false
			}
		}
	}
	return true
}
