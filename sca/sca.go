// Package sca exposes local dependency scanning and SBOM export to Go callers.
// Metadata resolution may use the network; no remote vulnerability audit is run.
package sca

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/winezer0/murphysec/v3/infra/networkpolicy"
	"github.com/winezer0/murphysec/v3/inspector"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/module/gradle"
	"github.com/winezer0/murphysec/v3/module/maven"
	"github.com/winezer0/murphysec/v3/projectlicense"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/toolver"
	"github.com/winezer0/processkit/proxy"
	"github.com/winezer0/scago/dependencycache"
	"github.com/winezer0/scago/inventory"
)

var ErrInvalidPath = errors.New("sca: project path must be an existing directory")

// Options controls local dependency scanning. Build defaults to auto.
type Options struct {
	// Proxy overrides built-in HTTP routing for this scan. Nil preserves native
	// settings; non-nil must be resolved (system, custom or direct). External
	// build tools retain their own network settings. Offline still takes priority.
	Proxy *proxy.Policy
	// Offline blocks built-in metadata requests while allowing local evidence.
	// External build tools use their own network settings.
	Offline                  bool
	MavenEnvironment         *inventory.MavenEnvironment
	DependencyCache          dependencycache.Config
	MavenAuditPublicFallback bool
	Path                     string
	MavenModuleNames         []string
	GradleProjectNames       []string
	Build                    model.BuildMode
	SkipSkillScan            bool
	MavenCommand             string
}

// Result contains local dependency facts, diagnostics and task evidence.
type Result struct {
	ProjectPath string
	Modules     []model.Module
	Warnings    []scanerr.Param
	Task        *model.ScanTask
}

// Scan resolves a local project without creating or uploading a remote task.
// Partial dependency facts are returned alongside an error when available.
func Scan(ctx context.Context, options Options) (*Result, error) {
	if err := options.Build.Validate(); err != nil {
		return nil, err
	}
	ctx = normalizedContext(ctx)
	ctx, cleanup, err := networkpolicy.WithProxy(ctx, options.Proxy)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	path, err := projectPath(options.Path)
	if err != nil {
		return nil, err
	}
	ctx = scanerr.WithCtx(ctx)
	ctx = withOptionsContext(ctx, options)
	task := newScanTask(path, options)
	err = ScanTask(ctx, task)
	return newResult(task, ctx), err
}

// ScanTask populates task.Modules by analyzing the project's dependency files.
// It is useful to applications that already manage the ScanTask lifecycle.
// Attach a scanerr context before calling when warnings must be collected.
func ScanTask(ctx context.Context, task *model.ScanTask) error {
	if task == nil {
		return errors.New("sca: scan task is nil")
	}
	if err := task.Build.Validate(); err != nil {
		return err
	}
	if task.Build == "" {
		task.Build = model.BuildAuto
	}
	ctx = normalizedContext(ctx)
	ctx = model.WithScanTask(ctx, task)
	ctx = networkpolicy.WithOffline(ctx, task.Offline)
	return inspect(ctx)
}

// MarshalSPDX returns the scan as an SPDX 2.3 JSON document.
func (r *Result) MarshalSPDX() ([]byte, error) {
	if r == nil {
		return nil, errors.New("sca: result is nil")
	}
	task := &model.ScanTask{ProjectPath: r.ProjectPath, Modules: r.Modules}
	notes := make([]string, 0, len(r.Warnings))
	for _, warning := range r.Warnings {
		if warning.Content == "" {
			notes = append(notes, warning.Kind)
		} else {
			notes = append(notes, warning.Kind+": "+warning.Content)
		}
	}
	return inspector.BuildSpdxWithNotes(task, notes), nil
}

// WriteSPDX writes the scan as SPDX 2.3 JSON to w.
func (r *Result) WriteSPDX(w io.Writer) error {
	if w == nil {
		return errors.New("sca: SPDX writer is nil")
	}
	data, err := r.MarshalSPDX()
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func inspect(ctx context.Context) error {
	_ = projectlicense.ScanDir(ctx)
	return inspector.ManagedInspect(ctx)
}

func newScanTask(path string, options Options) *model.ScanTask {
	return &model.ScanTask{
		ProjectPath:     path,
		Offline:         options.Offline,
		Build:           options.Build,
		SkipSkillScan:   options.SkipSkillScan,
		MavenModuleName: append([]string(nil), options.MavenModuleNames...),
	}
}

func newResult(task *model.ScanTask, ctx context.Context) *Result {
	if task.Modules == nil {
		task.Modules = make([]model.Module, 0)
	}
	return &Result{
		ProjectPath: task.ProjectPath,
		Modules:     task.Modules,
		Warnings:    scanerr.GetAll(ctx),
		Task:        task,
	}
}

func projectPath(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", ErrInvalidPath
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("sca: resolve project path: %w", err)
	}
	info, err := os.Stat(absolute)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("%w: %s", ErrInvalidPath, path)
	}
	return absolute, nil
}

func normalizedContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func withMavenCommand(ctx context.Context, command string) context.Context {
	if command == "" {
		return ctx
	}
	return toolver.WithMavenCommandOverride(ctx, command)
}

func withOptionsContext(ctx context.Context, options Options) context.Context {
	ctx = networkpolicy.WithOffline(ctx, options.Offline)
	var target inventory.MavenEnvironment
	if options.MavenEnvironment != nil {
		target = *options.MavenEnvironment
	}
	ctx = maven.WithTargetEnvironment(ctx, target)
	ctx = maven.WithRepositoryPolicy(ctx, maven.RepositoryPolicy{AuditPublicFallback: options.MavenAuditPublicFallback, DependencyCache: options.DependencyCache})
	ctx = withMavenCommand(ctx, options.MavenCommand)
	if len(options.GradleProjectNames) > 0 {
		ctx = context.WithValue(ctx, gradle.ProjectFilterCtxKey, gradle.ProjectFilter{
			ProjectNames: append([]string(nil), options.GradleProjectNames...),
		})
	}
	return ctx
}
