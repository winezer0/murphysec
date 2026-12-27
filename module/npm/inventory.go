package npm

import (
	"github.com/package-url/packageurl-go"
	"github.com/winezer0/scago/inventory"
	"strings"
)

const (
	npmDependencies         = "dependencies"
	npmDevDependencies      = "devDependencies"
	npmOptionalDependencies = "optionalDependencies"
	npmPeerDependencies     = "peerDependencies"
)

func npmManifestEvidence(path string) []inventory.Reference {
	return []inventory.Reference{{Kind: inventory.EvidenceManifest, Location: &inventory.Location{Path: path, LineBase: -1, ColumnBase: -1}}}
}

func npmManifestDeclaration(path, version, scope string, optional bool) *inventory.Declaration {
	d := &inventory.Declaration{Version: version, DeclaredScope: scope, Optional: &optional, Evidence: npmManifestEvidence(path)}
	if scope == npmDevDependencies {
		d.Scope = inventory.ScopeDevelopment
	}
	return d
}

func npmSubjectPURL(name string) string {
	namespace, base := "", name
	if i := strings.LastIndex(name, "/"); i >= 0 {
		namespace, base = name[:i], name[i+1:]
	}
	return packageurl.NewPackageURL("npm", namespace, base, "", nil, "").ToString()
}
