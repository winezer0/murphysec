package model

import (
	"context"
	"path/filepath"

	"github.com/winezer0/murphysec/v3/env"
	"github.com/winezer0/murphysec/v3/scanerr"
)

type InspectionTask struct {
	scanTask      *ScanTask
	inspectionDir string
	noCopy
}

func (i *InspectionTask) MavenModuleName() []string {
	return i.scanTask.MavenModuleName
}

// IsNoBuild返回当前扫描器是否编译
func (i *InspectionTask) IsNoBuild() bool {
	return i.scanTask.Build == BuildOff || env.DoNotBuild
}

// BuildMode returns the requested policy before process-wide safety restrictions.
func (i *InspectionTask) BuildMode() BuildMode { return i.scanTask.Build }

// RecordBuildFailure marks an unmet explicit build requirement without losing data.
func (i *InspectionTask) RecordBuildFailure(ctx context.Context, detail string) {
	if i.scanTask.Build == BuildOn {
		scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindBuildRequirementUnmet, Content: detail})
	}
}
func (i *InspectionTask) IsInternalCmd() bool {
	return i.scanTask.IsInternalCmd
}

// Dir 返回当前扫描器扫描的路径，绝对路径
func (i *InspectionTask) Dir() string {
	return i.inspectionDir
}

// RelDir 返回相对路径
func (i *InspectionTask) RelDir() string {
	rel, e := filepath.Rel(i.scanTask.ProjectPath, i.inspectionDir)
	if e != nil {
		return ""
	}
	return rel
}

type _InspectionTaskCtxKey struct{}

var inspectionTaskCtxKey _InspectionTaskCtxKey

func WithInspectionTask(ctx context.Context, task *InspectionTask) context.Context {
	if task == nil {
		panic("task == nil")
	}
	return context.WithValue(ctx, inspectionTaskCtxKey, task)
}

func UseInspectionTask(ctx context.Context) *InspectionTask {
	i, _ := ctx.Value(inspectionTaskCtxKey).(*InspectionTask)
	return i
}

func (i *InspectionTask) AddModule(module Module) {
	if filepath.IsAbs(module.ModulePath) {
		relPath, _ := filepath.Rel(i.scanTask.ProjectPath, module.ModulePath)
		module.ModulePath = relPath
	}
	if module.ModulePath == "." {
		module.ModulePath = "./"
	}
	module.ModulePath = filepath.ToSlash(module.ModulePath)
	i.scanTask.Modules = append(i.scanTask.Modules, module)
}

type RegisteredAutoBuild struct {
	task   *ScanTask
	ctx    context.Context
	marked bool
	noCopy
}

func (r *RegisteredAutoBuild) MarkFailed() {
	if r.marked {
		return
	}
	r.marked = true
	r.task.AutoBuildFailedCount++
	if r.task.Build == BuildOn {
		scanerr.Add(r.ctx, scanerr.Param{Kind: scanerr.KindBuildRequirementUnmet})
	}
}

func (r *RegisteredAutoBuild) MarkDisabled() {
	if r.marked {
		return
	}
	r.marked = true
	r.task.AutoBuildCount--
	if r.task.Build == BuildOn {
		scanerr.Add(r.ctx, scanerr.Param{Kind: scanerr.KindBuildRequirementUnmet})
	}
}

func (i *InspectionTask) RegisterAutoBuild(ctx context.Context) *RegisteredAutoBuild {
	i.scanTask.AutoBuildCount++
	return &RegisteredAutoBuild{task: i.scanTask, ctx: ctx}
}
