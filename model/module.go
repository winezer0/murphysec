package model

import (
	"github.com/winezer0/murphysec/v3/utils"
	"github.com/winezer0/scago/inventory"
)

type Module struct {
	Declarations []inventory.Declaration `json:"declarations,omitempty"`
	Decisions    []inventory.Decision    `json:"decisions,omitempty"`
	// Project is the source module's resolved identity, separate from its dependencies.
	// A nil value means the inspector has not supplied an explicit project root.
	Project        *Component       `json:"project,omitempty"`
	ModuleName     string           `json:"module_name"`
	ModuleVersion  string           `json:"module_version"`
	ModulePath     string           `json:"module_path"`
	PackageManager string           `json:"package_manager"`
	Dependencies   []DependencyItem `json:"dependencies,omitempty"`
	ScanStrategy   ScanStrategy     `json:"scan_strategy"`
	MD5Hashes      []MD5Hash        `json:"md5_hashes,omitempty"` // MD5哈希列表
	SHA1Hashes     []SHA1Hash       `json:"sha1_hashes,omitempty"`
	SHA256Hashes   []SHA256Hash     `json:"sha256_hashes,omitempty"` // SHA256哈希列表
	Patches        []string         `json:"patches,omitempty"`
}

func (m Module) String() string {
	var s = "[" + m.PackageManager + "]" + m.ModuleName
	if m.ModuleVersion != "" {
		s += "@" + m.ModuleVersion
	}
	return s
}

func (m Module) IsZero() bool {
	return m.Project == nil && len(m.Dependencies) == 0 && m.ModuleName == "" && m.ModuleVersion == ""
}

func (m Module) ComponentList() []Component {
	var r = make(map[Component]struct{})
	__componentList(m.Dependencies, r)
	return utils.KeysOfMap(r)
}

func __componentList(deps []DependencyItem, m map[Component]struct{}) {
	for _, dep := range deps {
		m[dep.Component] = struct{}{}
		__componentList(dep.Dependencies, m)
	}
}
