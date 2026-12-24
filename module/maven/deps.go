package maven

import (
	"github.com/winezer0/scago/inventory"
	"sort"
)

type DepsMap struct {
	m map[moduleIdentity]depsElement
}

type moduleIdentity struct {
	coordinate Coordinate
	path       string
}

func newDepsMap() *DepsMap {
	return &DepsMap{
		m: map[moduleIdentity]depsElement{},
	}
}

func (d *DepsMap) ListAllEntries() []depsElement {
	var rs []depsElement
	for _, it := range d.m {
		rs = append(rs, it)
	}
	sort.Slice(rs, func(i, j int) bool {
		if comparison := rs[i].coordinate.Compare(rs[j].coordinate); comparison != 0 {
			return comparison < 0
		}
		return rs[i].relativePath < rs[j].relativePath
	})
	return rs
}

type depsElement struct {
	declarations []inventory.Declaration
	coordinate   Coordinate
	children     []Dependency
	relativePath string
}

func (d *DepsMap) put(coordinate Coordinate, children []Dependency, path string) {
	d.m[moduleIdentity{coordinate, path}] = depsElement{
		coordinate:   coordinate,
		children:     children,
		relativePath: path,
	}
}

func (d *DepsMap) allEmpty() bool {
	for _, it := range d.m {
		if len(it.children) > 0 {
			return false
		}
	}
	return true
}
