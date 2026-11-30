package npm

import (
	"fmt"
	"github.com/samber/lo"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/module/npm/shared"
	v1 "github.com/winezer0/murphysec/v3/module/npm/v1"
)

func processV1Lockfile(data []byte, pkg *pkgFile) ([]model.DependencyItem, error) {
	lf, e := v1.ParseLockfile(data)
	if e != nil {
		return nil, e
	}
	entries := pkg.DependenciesEntries()
	entries = append(entries, pkg.DevDependenciesEntries()...)
	lo.Uniq(entries)
	nodes, e := lf.Build(entries, false)
	if e != nil {
		return nil, fmt.Errorf("build dependencies tree: %w", e)
	}
	return shared.ConvNodes(nodes), nil
}
