package maven

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/infra/ui"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/scago/inventory"
	"go.uber.org/zap"
)

type Dependency struct {
	// nativeRelation is set only for retained facts whose incoming path is unknown.
	nativeRelation           model.DependencyRelation
	UnpropagatedDeclarations []inventory.Declaration `json:"unpropagated_declarations,omitempty"`
	Conditions               []string                `json:"conditions,omitempty"`
	Evidence                 []inventory.Reference   `json:"evidence,omitempty"`
	VersionEvidence          []inventory.Reference   `json:"version_evidence,omitempty"`
	Diagnostics              []inventory.Diagnostic  `json:"diagnostics,omitempty"`
	Exclusions               []string                `json:"exclusions,omitempty"`
	Coordinate
	Children        []Dependency `json:"children,omitempty"`
	Scope           string       `json:"scope"`
	Type            string       `json:"type,omitempty"`
	Classifier      string       `json:"classifier,omitempty"`
	DeclaredScope   string       `json:"declared_scope,omitempty"`
	Optional        bool         `json:"optional,omitempty"`
	DeclaredVersion string       `json:"declared_version,omitempty"`
	VersionSource   string       `json:"version_source,omitempty"`
}

func (d Dependency) IsZero() bool {
	return len(d.Children) == 0 && d.ArtifactId == "" && d.GroupId == "" && d.Version == ""
}
func checkMavenModule(ctx context.Context, dir string) bool {
	task := model.UseInspectionTask(ctx)
	mavenModule := task.MavenModuleName()
	if len(mavenModule) == 0 {
		return true
	}
	for _, j := range mavenModule {
		if j == filepath.Dir(dir) {
			return true
		}
	}
	return false
}
func (d Dependency) String() string {
	return fmt.Sprintf("%v: %v", d.Coordinate, d.Children)
}

func ScanMavenProject(ctx context.Context, task *model.InspectionTask) ([]model.Module, error) {
	log := logctx.Use(ctx)
	dir := task.Dir()

	var modules []model.Module
	var e error
	var useBackupResolver = false
	var deps *DepsMap

	registeredAutoBuild := task.RegisterAutoBuild(ctx)
	// check maven version, skip maven scan if check fail
	mvnCmdInfo, e := CheckMvnCommand(ctx, task.IsNoBuild())
	if e != nil {
		if errors.Is(e, ErrMvnDisabled) {
			scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindBuildDisabled})
			registeredAutoBuild.MarkDisabled()
		} else if errors.Is(e, ErrMvnNotFound) {
			registeredAutoBuild.MarkFailed()
			scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenNotFound})
			log.Sugar().Warnf("Mvn command not found %v", e)
		}
		useBackupResolver = true
		if !errors.Is(e, ErrMvnDisabled) {
			registeredAutoBuild.MarkFailed()
		}
	} else {
		log.Sugar().Infof("Mvn command found: %s", mvnCmdInfo)
		var e error
		deps, e = ScanDepsByPluginCommand(ctx, dir, mvnCmdInfo)
		if e != nil {
			registeredAutoBuild.MarkFailed()
			log.Error("Scan maven dependencies failed", zap.Error(e))
			useBackupResolver = deps == nil
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	// analyze pom file
	if useBackupResolver {
		ui.Use(ctx).Display(ui.MsgWarn, "通过 Maven获取依赖信息失败，可能会导致检测结果不完整或失败，访问 https://murphysec.com/docs/faqs/quick-start-for-beginners/programming-language-supported.html 了解详情")
		deps, e = BackupResolve(ctx, dir)
		if e != nil {
			log.Error("Use backup resolver failed", zap.Error(e))
			scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenProfileResolution, Content: e.Error()})
		}
	}
	if deps == nil {
		return nil, ErrInspection
	}

	var strategy = model.ScanStrategyNormal
	if useBackupResolver {
		strategy = model.ScanStrategyBackup
	}
	for _, entry := range deps.ListAllEntries() {
		if !checkMavenModule(ctx, entry.relativePath) {
			continue
		}
		dependencies := convDeps(entry.children)
		if useBackupResolver {
			preserveDeclarations(dependencies)
		}
		task.AddModule(model.Module{
			Project: &model.Component{
				CompName: entry.coordinate.Name(), CompVersion: entry.coordinate.Version, EcoRepo: EcoRepo,
			},
			PackageManager: "maven",
			ModuleName:     entry.coordinate.Name(),
			ModuleVersion:  entry.coordinate.Version,
			ModulePath:     filepath.Join(dir, entry.relativePath),
			Dependencies:   dependencies,
			Declarations:   entry.declarations,
			ScanStrategy:   strategy,
		})
	}
	return modules, nil
}

func convDeps(deps []Dependency) []model.DependencyItem {
	rs := make([]model.DependencyItem, 0)
	for _, it := range deps {
		d := _convDep(it)
		if d == nil {
			continue
		}
		d.DependencyRelation = model.DependencyRelationDirect
		if it.nativeRelation != model.DependencyRelationEmptyStr {
			d.DependencyRelation = it.nativeRelation
		}
		rs = append(rs, *d)
	}
	return rs
}

func _convDep(dep Dependency) *model.DependencyItem {
	if dep.IsZero() {
		return nil
	}
	d := &model.DependencyItem{
		Diagnostics: dep.Diagnostics,
		Component: model.Component{
			MavenType:       dep.Type,
			MavenClassifier: dep.Classifier,
			CompName:        dep.Name(),
			CompVersion:     dep.Version,
			EcoRepo:         EcoRepo,
		},
		IsOnline:           model.IsOnlineTrue(),
		MavenScope:         dep.Scope,
		MavenExclusions:    append([]string(nil), dep.Exclusions...),
		MavenDeclaredScope: dep.DeclaredScope,
		MavenOptional:      dep.Optional,
		DevOnly:            dep.Scope == scopeTest,
		DependencyRelation: model.DependencyRelationTransitive,
	}
	d.DeclaredVersion = dep.DeclaredVersion
	if len(dep.Evidence) > 0 {
		scope := dep.DeclaredScope
		if d.DevOnly {
			scope = inventory.ScopeDevelopment
		}
		d.Declaration = &inventory.Declaration{Version: dep.DeclaredVersion, Scope: scope, DeclaredScope: dep.DeclaredScope, EffectiveScope: dep.Scope, Conditions: append([]string(nil), dep.Conditions...), Exclusions: append([]string(nil), dep.Exclusions...), Evidence: append([]inventory.Reference(nil), dep.Evidence...)}
		if dep.Version != "" && dep.DeclaredVersion != dep.Version {
			d.VersionSource = model.VersionSourceResolved
			d.Decisions = []inventory.Decision{{Kind: inventory.DecisionMediation, Original: dep.DeclaredVersion, Effective: dep.Version, Evidence: append(append([]inventory.Reference(nil), dep.VersionEvidence...), dep.Evidence...)}}
		}
	}
	if dep.VersionSource != "" {
		d.DeclaredVersion = dep.DeclaredVersion
		d.VersionSource = dep.VersionSource
	}
	if d.MavenScope == scopeTest || d.MavenScope == scopeProvided || d.MavenScope == scopeSystem {
		d.IsOnline.SetOnline(false)
	}
	for _, it := range dep.Children {
		dd := _convDep(it)
		if dd == nil {
			continue
		}
		d.Dependencies = append(d.Dependencies, *dd)
	}
	return d
}

var EcoRepo = model.EcoRepo{
	Ecosystem:  "maven",
	Repository: "",
}

// preserveDeclarations labels static POM evidence before endpoint selection.
func preserveDeclarations(deps []model.DependencyItem) {
	for i := range deps {
		if deps[i].DeclaredVersion == "" && deps[i].VersionSource == "" {
			deps[i].DeclaredVersion = deps[i].CompVersion
		}
		preserveDeclarations(deps[i].Dependencies)
	}
}
