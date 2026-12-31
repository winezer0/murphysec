package composer

import (
	"context"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"

	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/utils"
	"github.com/winezer0/scago/inventory"
	"go.uber.org/zap"
)

const _ComposerManifestFileSizeLimit = 4 * 1024 * 1024 // 4MiB
const _ComposerLockFileSizeLimit = _ComposerManifestFileSizeLimit

type Inspector struct{}

func (Inspector) SupportFeature(feature model.InspectorFeature) bool {
	return feature == model.InspectorFeatureAllowNested
}

func (Inspector) String() string {
	return "Composer"
}

func (Inspector) CheckDir(ctx context.Context, dir string) bool {
	return utils.IsFile(filepath.Join(dir, "composer.json")) ||
		utils.IsFile(filepath.Join(dir, "composer.lock")) ||
		utils.IsFile(filepath.Join(dir, "installed.json")) ||
		utils.IsFile(filepath.Join(dir, "vendor", "composer", "installed.json"))
}

func (Inspector) InspectProject(ctx context.Context) error {
	logger := logctx.Use(ctx)
	task := model.UseInspectionTask(ctx)
	dir := task.Dir()
	manifestPath := filepath.Join(dir, "composer.json")
	modulePath := manifestPath
	manifest := &Manifest{}
	var e error
	if utils.IsFile(manifestPath) {
		manifest, e = readManifest(ctx, manifestPath)
		if e != nil {
			return e
		}
	} else {
		logger.Sugar().Infof("composer.json not found, fallback to installed/lock files. dir=%s", dir)
		modulePath = filepath.Join(dir, "installed.json")
		if !utils.IsFile(modulePath) {
			modulePath = filepath.Join(dir, "vendor", "composer", "installed.json")
			if !utils.IsFile(modulePath) {
				modulePath = filepath.Join(dir, "composer.lock")
			}
		}
	}
	module := &model.Module{
		PackageManager: "composer",
		ModuleName:     manifest.Name,
		ModuleVersion:  manifest.Version,
		ModulePath:     modulePath,
	}
	if module.ModuleName == "" {
		module.ModuleName = filepath.Base(dir)
	}
	lockfilePkgs := map[string]Package{}

	{
		if utils.IsFile(manifestPath) && !utils.IsPathExist(filepath.Join(dir, "composer.lock")) {
			// temporarily remove the doComposerInstall
		}
		composerLockFilePath := filepath.Join(dir, "composer.lock")
		logger.Debug("Reading composer.lock", zap.String("path", composerLockFilePath))
		pkgs, e := readComposerLockFile(composerLockFilePath)
		if e != nil {
			logger.Sugar().Infof("Read composer lock file failed: %s", e.Error())
		}
		installedPaths := []string{
			filepath.Join(dir, "installed.json"),
			filepath.Join(dir, "vendor", "composer", "installed.json"),
		}
		for _, installedPath := range installedPaths {
			installedPkgs, ie := readComposerInstalledFile(installedPath)
			if ie != nil {
				logger.Sugar().Debugf("Read installed.json failed: %s", ie.Error())
				continue
			}
			pkgs = append(pkgs, installedPkgs...)
		}
		pkgs = append(pkgs, vendorScan(ctx, filepath.Join(dir, "vendor"))...)
		for _, it := range pkgs {
			if it.Version == "" || isVersionConstrain(it.Version) {
				continue
			}
			if it.Source.Location != nil {
				rel, err := filepath.Rel(dir, it.Source.Location.Path)
				if err != nil {
					return err
				}
				it.Source.Location.Path = filepath.ToSlash(filepath.Join(task.RelDir(), rel))
			}
			lockfilePkgs[it.Name] = it
		}
	}

	roots := map[string]string{}
	for _, requiredPkg := range manifest.Require {
		roots[requiredPkg.Name] = requiredPkg.Version
	}
	if len(roots) == 0 {
		for name := range lockfilePkgs {
			roots[name] = ""
		}
	}
	var rootNames []string
	for name := range roots {
		rootNames = append(rootNames, name)
	}
	sort.Strings(rootNames)
	for _, name := range rootNames {
		source := inventory.Reference{Kind: inventory.EvidenceManifest, Location: &inventory.Location{Path: filepath.ToSlash(filepath.Join(task.RelDir(), "composer.json")), LineBase: -1, ColumnBase: -1}}
		if isPlatformRequirement(name) {
			module.Declarations = append(module.Declarations, platformDeclaration(name, roots[name], source))
			continue
		}
		node := _buildDepTree(lockfilePkgs, map[string]struct{}{}, name, roots[name], source)
		if node != nil {
			// Manifest requirements prove directness; lockfile-only roots do not.
			if len(manifest.Require) > 0 {
				node.DependencyRelation = model.DependencyRelationDirect
				node.IsDirectDependency = true
			}
			module.Dependencies = append(module.Dependencies, *node)
		}
	}
	if module.IsZero() {
		return nil
	}
	task.AddModule(*module)
	return nil
}

func isVersionConstrain(v string) bool {
	if v == "" {
		return false
	}
	if v[0] == '^' || v[0] == '~' || v[0] == '>' || v[0] == '<' || v[0] == '=' {
		return true
	}
	if strings.Contains(v, "||") || strings.Contains(v, ",") {
		return true
	}
	return false
}

func _buildDepTree(lockfile map[string]Package, visitedDep map[string]struct{}, targetName string, versionConstraint string, source inventory.Reference) *model.DependencyItem {
	if isPlatformRequirement(targetName) {
		return nil
	}
	if _, ok := visitedDep[targetName]; ok || len(visitedDep) > 3 {
		return nil
	}
	visitedDep[targetName] = struct{}{}
	defer delete(visitedDep, targetName)
	rs := &model.DependencyItem{
		Component: model.Component{
			CompName:        targetName,
			CompVersion:     versionConstraint,
			DeclaredVersion: versionConstraint,
			EcoRepo:         EcoRepo,
		},
	}
	if versionConstraint != "" {
		source.OriginalName = targetName
		rs.Declaration = &inventory.Declaration{Version: versionConstraint, Evidence: []inventory.Reference{source}}
	}
	pkg := lockfile[rs.CompName]
	if pkg.Version == "" {
		return rs // fallback
	}
	rs.CompVersion = pkg.Version
	for _, requirement := range pkg.Require {
		if isPlatformRequirement(requirement.Name) {
			rs.UnpropagatedDeclarations = append(rs.UnpropagatedDeclarations, platformDeclaration(requirement.Name, requirement.Version, pkg.Source))
			continue
		}
		node := _buildDepTree(lockfile, visitedDep, requirement.Name, requirement.Version, pkg.Source)
		if node != nil {
			rs.Dependencies = append(rs.Dependencies, *node)
		}
	}
	return rs
}

const (
	composerPlatformContext = "composer.platform"
	composerPlatformReason  = "composer_platform_requirement"
)

// Platform requirements describe the target PHP runtime, not Packagist packages.
// Keep their constraints as declarations without inventing an observed runtime.
func isPlatformRequirement(name string) bool {
	switch name {
	case "php", "php-64bit", "php-ipv6", "php-zts", "php-debug", "hhvm", "composer", "composer-plugin-api", "composer-runtime-api":
		return true
	default:
		return !strings.Contains(name, "/") && (strings.HasPrefix(name, "ext-") || strings.HasPrefix(name, "lib-"))
	}
}

func platformDeclaration(name, constraint string, source inventory.Reference) inventory.Declaration {
	source.OriginalName = name
	return inventory.Declaration{
		Version: constraint, Disposition: inventory.DeclarationNotPropagated,
		Reason: composerPlatformReason, Context: map[string]string{composerPlatformContext: name},
		Evidence: []inventory.Reference{source},
	}
}

type Element struct {
	Name    string
	Version string
}

type Package struct {
	Element
	Require []Element
	Source  inventory.Reference
}

type Manifest struct {
	Element
	Require []Element
}

func vendorScan(ctx context.Context, dir string) []Package {
	logger := logctx.Use(ctx)
	logger.Debug("vendorScan", zap.String("dir", dir))
	defer logger.Debug("vendorScan terminated")
	var rs []Package
	e := filepath.Walk(dir, func(path string, info fs.FileInfo, err error) error {
		if info == nil {
			return nil
		}
		if info.Name() == "composer.json" {
			m, e := readManifest(ctx, path)
			if e != nil {
				return nil
			}
			var p Package
			p.Name = m.Name
			p.Version = m.Version
			for _, it := range m.Require {
				p.Require = append(p.Require, it)
				p.Source = inventory.Reference{Kind: inventory.EvidenceManifest, Location: &inventory.Location{Path: path, LineBase: -1, ColumnBase: -1}}
			}
			rs = append(rs, p)
		}
		return nil
	})
	if e != nil {
		logger.Sugar().Warnf("Walk: %v", e)
	}
	return rs
}

var EcoRepo = model.EcoRepo{
	Ecosystem:  "composer",
	Repository: "",
}
