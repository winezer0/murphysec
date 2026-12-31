package npm

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/winezer0/murphysec/v4/model"
	"github.com/winezer0/murphysec/v4/utils"
	"github.com/winezer0/scago/inventory"
)

type v3Lockfile struct {
	Name            string               `json:"name"`
	Version         string               `json:"version"`
	LockfileVersion int                  `json:"lockfileVersion"`
	Packages        map[string]v3Package `json:"packages"`
}

type v3Package struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	Dev                  bool              `json:"dev"`
	Link                 bool              `json:"link"`
	Resolved             string            `json:"resolved"`
}

func processLockfileV3(data []byte) (r *model.DependencyItem, e error) {
	return processLockfileV3At(data, LockFileName)
}

func processLockfileV3At(data []byte, source string) (r *model.DependencyItem, e error) {
	version, err := parseLockfileVersion(data)
	if err != nil {
		return nil, err
	}
	if version != 2 && version != 3 {
		return nil, fmt.Errorf("unsupported packages lockfile version: %d", version)
	}
	var lockfile v3Lockfile
	if e := json.Unmarshal(data, &lockfile); e != nil {
		return nil, fmt.Errorf("parse lockfile failed: %w", e)
	}
	if lockfile.Packages == nil {
		lockfile.Packages = make(map[string]v3Package)
	}
	var rootNode model.DependencyItem
	visitor := v3Visitor{lockfile: &lockfile, source: source, expanded: map[string]bool{"": true}}
	visitor.visit(lockfile.Packages[""], nil, &rootNode)
	// The root importer does not contain dependencies declared by npm
	// workspace members. Include each workspace importer in the dependency
	// graph so a monorepo scan does not silently omit member dependencies.
	workspacePaths := make([]string, 0, len(lockfile.Packages))
	for packagePath := range lockfile.Packages {
		if packagePath == "" || strings.Contains("/"+packagePath+"/", "/node_modules/") {
			continue
		}
		workspacePaths = append(workspacePaths, packagePath)
	}
	sort.Strings(workspacePaths)
	for _, packagePath := range workspacePaths {
		workspace := lockfile.Packages[packagePath]
		segments := strings.Split(packagePath, "/")
		visitor.visit(workspace, segments, &rootNode)
	}
	rootNode.CompName = lockfile.Name
	rootNode.CompVersion = lockfile.Version
	if rootNode.CompName == "" {
		rootNode.CompName = lockfile.Packages[""].Name
	}
	if rootNode.CompVersion == "" {
		rootNode.CompVersion = lockfile.Packages[""].Version
	}
	for i := range rootNode.Dependencies {
		rootNode.Dependencies[i].DependencyRelation = model.DependencyRelationDirect
	}
	return &rootNode, nil
}

type v3Visitor struct {
	source   string
	lockfile *v3Lockfile
	expanded map[string]bool
}

const npmPackageReferencePrefix = "packages:"

func (visitor *v3Visitor) visit(pred v3Package, rPath []string, parent *model.DependencyItem) {
	var traversalDependencies = func(m map[string]string, scope string, optional bool) {
		names := make([]string, 0, len(m))
		for name := range m {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, succName := range names {
			var succPath, succSegments, succ, ok = findV3Package(visitor.lockfile.Packages, rPath, succName)
			if !ok {
				if optional {
					d := *npmManifestDeclaration(visitor.source, m[succName], scope, true)
					d.SubjectPURL, d.Disposition, d.Reason = npmSubjectPURL(succName), inventory.DeclarationNotPropagated, inventory.ReasonNPMOptionalNotLocked
					d.Context = map[string]string{npmPackageReferencePrefix: strings.Join(rPath, "/")}
					parent.UnpropagatedDeclarations = append(parent.UnpropagatedDeclarations, d)
				}
				continue
			}
			// Preserve alias dependency names (e.g. "string-width-cjs": "npm:string-width@^4.2.0").
			name := succName
			if name == "" {
				name = succ.Name
			}
			declaration := inventory.Declaration{Version: m[succName], DeclaredScope: scope, Optional: &optional}
			if succ.Dev {
				declaration.Scope = inventory.ScopeDevelopment
			}
			dep := model.DependencyItem{Component: model.Component{CompName: name, CompVersion: succ.Version, EcoRepo: EcoRepo}, InstanceRef: npmPackageReferencePrefix + succPath, DependencyRelation: model.DependencyRelationTransitive, DevOnly: succ.Dev, Declaration: &declaration}
			dep.IsOnline.SetOnline(!succ.Dev)
			// Keep every incoming edge, including cycle-closing references, but
			// materialize each installed node's outgoing declarations only once.
			if !visitor.expanded[succPath] {
				visitor.expanded[succPath] = true
				visitor.visit(succ, succSegments, &dep)
			}
			parent.Dependencies = append(parent.Dependencies, dep)
		}
	}
	traversalDependencies(pred.Dependencies, npmDependencies, false)
	traversalDependencies(pred.OptionalDependencies, npmOptionalDependencies, true)
	traversalDependencies(pred.PeerDependencies, npmPeerDependencies, false)
	traversalDependencies(pred.DevDependencies, npmDevDependencies, false)
}

func findV3Package(packages map[string]v3Package, rPath []string, name string) (key string, segments []string, pkg v3Package, ok bool) {
	key, segments, pkg, ok = npmFindCorrectPair(packages, rPath, name)
	if ok && pkg.Link {
		key = pkg.Resolved
		pkg, ok = packages[key]
		segments = strings.Split(key, "/")
	}
	return
}

func npmFindCorrectPair[U any](m map[string]U, rp []string, name string) (key string, segments []string, value U, ok bool) {
	rp = utils.CopySlice(rp)
	for {
		segments = append(rp, "node_modules", name)
		key = strings.Join(segments, "/")
		value, ok = m[key]
		if ok {
			return
		}
		segments = append(rp, name)
		key = strings.Join(segments, "/")
		value, ok = m[key]
		if ok {
			return
		}
		if len(rp) == 0 {
			break
		}
		rp = rp[:len(rp)-1]
	}
	key = ""
	segments = nil
	return
}
