package maven

import (
	"github.com/vifraa/gopom"
	"github.com/winezer0/scago/inventory"
)

// Source ownership is captured before model management mutates dependency values.
func (p *pomBuilder) recordDependencySources(dependencies []gopom.Dependency, source string) {
	for _, dep := range dependencies {
		p.deps.sources[identityOf(dep)] = source
	}
}

func mavenDeclarationReference(source string) inventory.Reference {
	return inventory.Reference{Kind: inventory.EvidenceManifest, Location: &inventory.Location{Path: source, LineBase: -1, ColumnBase: -1}}
}

func (p *Pom) dependencyDeclaration(dep gopom.Dependency) inventory.Declaration {
	if declaration, ok := p.declarations[identityOf(dep)]; ok {
		return declaration
	}
	return inventory.Declaration{Version: dep.Version}
}

func (p *Pom) managementEvidence(identity dependencyIdentity) []inventory.Reference {
	if source := p.depmSet.sources[identity]; source != "" {
		return []inventory.Reference{mavenDeclarationReference(source)}
	}
	return nil
}
