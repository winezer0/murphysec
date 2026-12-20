package npm

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/winezer0/murphysec/v3/env"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/utils"
	"go.uber.org/zap"
)

type Inspector struct{}

const PackageFileName = "package.json"
const LockFileName = "package-lock.json"

var autoBuildDisabled = errors.New("auto build disabled")

func (Inspector) SupportFeature(feature model.InspectorFeature) bool {
	return model.InspectorFeatureAllowNested&feature > 0
}

func (Inspector) String() string {
	return "Npm"
}

func (Inspector) CheckDir(ctx context.Context, dir string) bool {
	packageFileExists := utils.IsFile(filepath.Join(dir, PackageFileName))
	lockFileExists := utils.IsFile(filepath.Join(dir, LockFileName))
	if !packageFileExists && !lockFileExists {
		return false
	}
	if !packageFileExists && hasOtherPackageManagerLock(dir) {
		return false
	}
	if lockFileExists {
		return true
	}
	return !hasOtherPackageManagerLock(dir)
}

func hasOtherPackageManagerLock(dir string) bool {
	for _, name := range []string{"yarn.lock", "pnpm-lock.yaml", "pnpm-lock.aml", "oh-package-lock.json5"} {
		if utils.IsFile(filepath.Join(dir, name)) {
			return true
		}
	}
	return false
}

func (Inspector) InspectProject(ctx context.Context) error {
	m, e := ScanNpmProject(ctx)
	if e != nil {
		return e
	}
	for _, it := range m {
		model.UseInspectionTask(ctx).AddModule(it)
	}
	return nil
}

func ScanNpmProject(ctx context.Context) ([]model.Module, error) {
	logger := logctx.Use(ctx)
	dir := model.UseInspectionTask(ctx).Dir()
	packagePath := filepath.Join(dir, PackageFileName)
	module := model.Module{
		PackageManager: "npm",
		ModuleName:     "",
		ModuleVersion:  "",
		ModulePath:     packagePath,
	}
	if !skipWorkspaceDirectory(ctx, dir) {
		logger.Warn("director skip ", zap.String("workspace directory detected", dir))
		return make([]model.Module, 0), nil
	}
	lockfilePath := filepath.Join(dir, LockFileName)
	data, e := os.ReadFile(packagePath)
	hasManifest := e == nil
	var packageFile *pkgFile
	if e != nil {
		if !errors.Is(e, os.ErrNotExist) {
			return nil, fmt.Errorf("reading package file: %w", e)
		}
		data, e = os.ReadFile(lockfilePath)
		if e != nil {
			return nil, fmt.Errorf("reading package-lock file without package.json: %w", e)
		}
		packageFile, e = packageFileFromLockfile(data)
		if e != nil {
			return nil, e
		}
		module.ModulePath = lockfilePath
	} else {
		packageFile, e = parsePkgFile(data)
		if e != nil {
			return nil, e
		}
	}
	module.ModuleName = packageFile.Name
	module.ModuleVersion = packageFile.Version
	fallbackToManifest := func() ([]model.Module, error) {
		logger.Warn("fallback to read package.json only")
		scanerr.Add(ctx, scanerr.Param{
			Kind:    scanerr.KindNpmManifestOnly,
			Content: "package-lock.json unavailable; dependency versions are declarations and transitive dependencies may be missing",
		})
		mergePackageJsonIntoModule(&module, packageFile)
		return []model.Module{module}, nil
	}
	task := model.UseInspectionTask(ctx)
	if !utils.IsPathExist(lockfilePath) || (hasManifest && task.BuildMode() == model.BuildOn) {
		e = doNpmInstallInDir(ctx, dir)
		if e != nil {
			task.RecordBuildFailure(ctx, e.Error())
		}
		if errors.Is(e, autoBuildDisabled) {
			return fallbackToManifest()
		}
		if e != nil {
			logger.Warn("npm install failed: " + dir)
		}
		if !utils.IsPathExist(lockfilePath) {
			return fallbackToManifest()
		}
	}
	data, e = os.ReadFile(lockfilePath)
	if e != nil {
		return nil, fmt.Errorf("reading package-lock file: %w", e)
	}
	lockfileVer, e := parseLockfileVersion(data)
	if e != nil {
		return nil, e
	}
	if lockfileVer == 2 || lockfileVer == 3 {
		parsed, e := processLockfileV3(data)
		if e != nil {
			return nil, fmt.Errorf("packages lockfile: %w", e)
		}
		module.ModuleName = parsed.CompName
		module.ModuleVersion = parsed.CompVersion
		module.Dependencies = parsed.Dependencies
		return []model.Module{module}, nil
	}

	deps, e := processV1Lockfile(data, packageFile)
	if e != nil {
		return nil, e
	}
	module.Dependencies = utils.NoNilSlice(deps)
	return []model.Module{module}, nil
}

func doNpmInstallInDir(ctx context.Context, dir string) error {
	logger := logctx.Use(ctx)
	task := model.UseInspectionTask(ctx)
	if env.DoNotBuild || env.DoNotNpmInstall || (task != nil && task.IsNoBuild()) {
		logger.Warn("lockfile not found, and auto build is disabled, skip")
		return autoBuildDisabled
	}
	logger.Info("lockfile not found, do npm install...")
	cmd := exec.CommandContext(ctx, "npm", "i", "--package-lock-only")
	cmd.Dir = dir
	logger.Info("command: npm i --package-lock-only")
	stdout, e := cmd.StdoutPipe()
	if e != nil {
		panic(e)
	}
	go func() {
		logger.Debug("npm log forwarding begin...")
		defer func() { logger.Debug("npm log forwarding end.") }()
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 1024), 1024)
		scanner.Split(bufio.ScanLines)
		for scanner.Scan() {
			logger.Debug("npm:", zap.String("log", scanner.Text()))
		}
	}()
	logger.Debug("command start")
	e = cmd.Start()
	if e != nil {
		return fmt.Errorf("start npm install command failed: %w", e)
	}
	logger.Debug("waiting...")
	e = cmd.Wait()
	if e != nil {
		return fmt.Errorf("wait npm install command terminate: %w", e)
	}
	logger.Debug("done.")
	return nil
}

func mergePackageJsonIntoModule(module *model.Module, packageFile *pkgFile) {
	productionDependencies := packageFile.DependenciesEntries()
	productionNames := make(map[string]struct{}, len(productionDependencies))
	for _, dependency := range productionDependencies {
		name, version := dependency[0], dependency[1]
		productionNames[name] = struct{}{}
		module.Dependencies = append(module.Dependencies, model.DependencyItem{
			Component: model.Component{
				CompName:        name,
				DeclaredVersion: version,
				EcoRepo:         EcoRepo,
			},
			DependencyRelation: model.DependencyRelationDirect,
			IsOnline:           model.IsOnlineTrue(),
		})
	}
	for _, dependency := range packageFile.DevDependenciesEntries() {
		name, version := dependency[0], dependency[1]
		if _, isProduction := productionNames[name]; isProduction {
			continue
		}
		module.Dependencies = append(module.Dependencies, model.DependencyItem{
			Component: model.Component{
				CompName:        name,
				DeclaredVersion: version,
				EcoRepo:         EcoRepo,
			},
			DependencyRelation: model.DependencyRelationDirect,
			IsOnline:           model.IsOnlineFalse(),
			DevOnly:            true,
		})
	}
}

var EcoRepo = model.EcoRepo{
	Ecosystem:  "npm",
	Repository: "",
}
