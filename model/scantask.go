package model

import (
	"context"
)

// ScanTask 表示当前扫描任务
type ScanTask struct {
	// Offline restricts built-in requests independently of external build tools.
	Offline         bool
	ProjectPath     string
	SkipSkillScan   bool
	Modules         []Module
	CodeFragments   []ComponentCodeFragment
	Build           BuildMode
	MavenModuleName []string

	AutoBuildCount int

	AutoBuildFailedCount int

	ProjectLicense ProjectLicense
}

func (s *ScanTask) BuildInspectionTask(dir string) *InspectionTask {
	return &InspectionTask{
		scanTask:      s,
		inspectionDir: dir,
	}
}

type _scanTaskType struct{}

var scanTaskType _scanTaskType

func WithScanTask(ctx context.Context, task *ScanTask) context.Context {
	return context.WithValue(ctx, scanTaskType, task)
}

func UseScanTask(ctx context.Context) *ScanTask {
	return ctx.Value(scanTaskType).(*ScanTask)
}
