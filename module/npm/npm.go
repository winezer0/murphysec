package npm

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/winezer0/murphysec/v4/env"
	"github.com/winezer0/murphysec/v4/infra/logctx"
	"github.com/winezer0/murphysec/v4/model"
	"github.com/winezer0/murphysec/v4/scanerr"
	"github.com/winezer0/murphysec/v4/utils"
	"github.com/winezer0/scago/inventory"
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
		if err := retainWorkspaceOverrideEvidence(ctx, packagePath); err != nil {
			return nil, err
		}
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
	module.Decisions = retainNpmOverrideEvidence(ctx, packageFile, packagePath, true)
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
		parsed, e := processLockfileV3At(data, lockfilePath)
		if e != nil {
			return nil, fmt.Errorf("packages lockfile: %w", e)
		}
		module.ModuleName = parsed.CompName
		module.ModuleVersion = parsed.CompVersion
		module.Dependencies = parsed.Dependencies
		module.Declarations = append(module.Declarations, parsed.UnpropagatedDeclarations...)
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
	optional := packageFile.OptionalDependencies
	productionDependencies := packageFile.DependenciesEntries()
	productionNames := make(map[string]struct{}, len(productionDependencies))
	for _, dependency := range productionDependencies {
		name, version := dependency[0], dependency[1]
		if _, overridden := optional[name]; overridden {
			module.Declarations = append(module.Declarations, inventory.Declaration{SubjectPURL: npmSubjectPURL(name), Version: version, DeclaredScope: npmDependencies, Disposition: inventory.DeclarationNotPropagated, Reason: inventory.ReasonNPMOptionalPrecedence, Evidence: npmManifestEvidence(module.ModulePath)})
			continue
		}
		productionNames[name] = struct{}{}
		module.Dependencies = append(module.Dependencies, model.DependencyItem{
			Component: model.Component{
				CompName:        name,
				DeclaredVersion: version,
				EcoRepo:         EcoRepo,
			},
			DependencyRelation: model.DependencyRelationDirect,
			IsOnline:           model.IsOnlineTrue(),
			Declaration:        npmManifestDeclaration(module.ModulePath, version, npmDependencies, false),
		})
	}
	for _, dependency := range (pkgFile{Dependencies: optional}).DependenciesEntries() {
		name, version := dependency[0], dependency[1]
		productionNames[name] = struct{}{}
		module.Dependencies = append(module.Dependencies, model.DependencyItem{Component: model.Component{CompName: name, DeclaredVersion: version, EcoRepo: EcoRepo}, DependencyRelation: model.DependencyRelationDirect, IsOnline: model.IsOnlineTrue(), Declaration: npmManifestDeclaration(module.ModulePath, version, npmOptionalDependencies, true)})
	}
	for _, dependency := range packageFile.DevDependenciesEntries() {
		name, version := dependency[0], dependency[1]
		if _, isProduction := productionNames[name]; isProduction {
			appendSharedDevelopmentDeclaration(module, name, version)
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
			Declaration:        npmManifestDeclaration(module.ModulePath, version, npmDevDependencies, false),
		})
	}
}

// A shared dev declaration keeps the selected production identity and records
// another incoming declaration, rather than selecting a second package version.
func appendSharedDevelopmentDeclaration(module *model.Module, name, version string) {
	for _, target := range module.Dependencies {
		if target.CompName != name {
			continue
		}
		target.Declaration = npmManifestDeclaration(module.ModulePath, version, npmDevDependencies, false)
		target.Declaration.Scope = inventory.ScopeDevelopment
		module.Dependencies = append(module.Dependencies, target)
		return
	}
}

func retainWorkspaceOverrideEvidence(ctx context.Context, source string) error {
	data, err := os.ReadFile(source)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading workspace manifest: %w", err)
	}
	manifest, err := parsePkgFile(data)
	if err != nil {
		return err
	}
	retainNpmOverrideEvidence(ctx, manifest, source, false)
	return nil
}

func retainNpmOverrideEvidence(ctx context.Context, manifest *pkgFile, source string, root bool) []inventory.Decision {
	decisions, issues := inventory.NPMOverrideObservations(manifest.Overrides, source, root)
	for _, issue := range issues {
		scanerr.Add(ctx, scanerr.Param{Kind: issue.Code, Content: issue.Message, Information: true, Evidence: issue.Evidence})
	}
	return decisions
}

var EcoRepo = model.EcoRepo{
	Ecosystem:  "npm",
	Repository: "",
}
