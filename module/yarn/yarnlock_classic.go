package yarn

import (
	"regexp"

	"github.com/iseki0/go-yarnlock"
	"github.com/winezer0/murphysec/v3/module/pkgjs"
)

func buildDepTree(lkFile yarnlock.LockFile, pkg *pkgjs.Pkg) []Dep {
	buildRoots := func(roots map[string]string) []Dep {
		var dependencies []Dep
		for name, version := range roots {
			if node := _buildDepTree(lkFile, name+"@"+version, map[string]struct{}{}, 5); node != nil {
				dependencies = append(dependencies, *node)
			}
		}
		return dependencies
	}
	productionPackages := make(map[packageKey]struct{})
	visited := make(map[string]struct{})
	for name, version := range pkg.Dependencies {
		collectClassicReachable(lkFile, name+"@"+version, visited, productionPackages)
	}
	return mergeDependencyScopesWithProductionReachability(buildRoots(pkg.Dependencies), buildRoots(pkg.DevDependencies), productionPackages)
}

func collectClassicReachable(lkFile yarnlock.LockFile, selector string, visited map[string]struct{}, packages map[packageKey]struct{}) {
	if _, seen := visited[selector]; seen {
		return
	}
	info, exists := lkFile[selector]
	if !exists {
		return
	}
	name, _ := parsePkgName(selector)
	if name == "" {
		return
	}
	visited[selector] = struct{}{}
	packages[packageKey{name, info.Version}] = struct{}{}
	for childName, childRange := range info.Dependencies {
		collectClassicReachable(lkFile, childName+"@"+childRange, visited, packages)
	}
	for childName, childRange := range info.OptionalDependencies {
		collectClassicReachable(lkFile, childName+"@"+childRange, visited, packages)
	}
}

func _buildDepTree(lkFile yarnlock.LockFile, element string, visitedKey map[string]struct{}, depth int) *Dep {
	if depth < 0 {
		return nil
	}
	if _, ok := visitedKey[element]; ok {
		return nil
	}
	visitedKey[element] = struct{}{}
	defer delete(visitedKey, element)

	info, ok := lkFile[element]
	if !ok {
		return nil
	}
	pkgName, pkgVer := parsePkgName(element)
	if pkgName == "" || pkgVer == "" {
		return nil
	}
	node := &Dep{
		Name:    pkgName,
		Version: info.Version,
	}
	type id struct {
		name    string
		version string
	}
	repeatedElement := map[id]struct{}{}
	for childComp, childVer := range lkFile[element].Dependencies {
		childKey := childComp + "@" + childVer
		c := _buildDepTree(lkFile, childKey, visitedKey, depth-1)
		if c == nil {
			continue
		}
		if _, ok := repeatedElement[id{c.Name, c.Version}]; ok {
			continue
		}
		repeatedElement[id{c.Name, c.Version}] = struct{}{}
		node.Children = append(node.Children, *c)
	}
	for childComp, childVer := range lkFile[element].OptionalDependencies {
		childKey := childComp + "@" + childVer
		c := _buildDepTree(lkFile, childKey, visitedKey, depth-1)
		if c == nil {
			continue
		}
		if _, ok := repeatedElement[id{c.Name, c.Version}]; ok {
			continue
		}
		repeatedElement[id{c.Name, c.Version}] = struct{}{}
		node.Children = append(node.Children, *c)
	}
	return node
}

var versionNpmPattern = regexp.MustCompile(`^npm:(.+?)@(.+)`)
var parsePkgNamePattern = regexp.MustCompile("(@?[^@]+)@(.+)")

func parsePkgName(input string) (pkgName string, pkgVersion string) {
	m := parsePkgNamePattern.FindStringSubmatch(input)
	if m == nil {
		return "", ""
	}
	if m := versionNpmPattern.FindStringSubmatch(m[2]); m != nil {
		return m[1], m[2]
	}
	return m[1], m[2]
}
