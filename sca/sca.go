// Package sca exposes Murphysec dependency scanning and vulnerability auditing
// to Go applications.
//
// Offline callers can scan a project and write SPDX without creating files:
//
//	result, err := sca.Scan(ctx, sca.Options{Path: projectDir, NoBuild: true})
//	if err != nil {
//		return err
//	}
//	return result.WriteSPDX(writer)
package sca

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/winezer0/murphysec/api"
	"github.com/winezer0/murphysec/gitinfo"
	"github.com/winezer0/murphysec/inspector"
	"github.com/winezer0/murphysec/model"
	"github.com/winezer0/murphysec/projectlicense"
	"github.com/winezer0/murphysec/scanerr"
	"github.com/winezer0/murphysec/toolver"
	"go.uber.org/zap"
)

var (
	ErrMissingToken = errors.New("sca: token is required")
	ErrInvalidPath  = errors.New("sca: project path must be an existing directory")
)

// Config configures access to the Murphysec audit service.
type Config struct {
	Token              string
	ServerURL          string
	AllowInsecure      bool
	EnableNetworkDebug bool
	Logger             *zap.Logger
}

// Options controls local dependency scanning and the project metadata sent to
// the audit service.
type Options struct {
	Path          string
	ProjectName   string
	ProjectsName  string
	TeamID        string
	Branch        string
	ProjectTags   []string
	NoBuild       bool
	Deep          bool
	SkipSkillScan bool
	Distribution  string
	MavenCommand  string
}

// Result contains the discovered dependency modules and, for Audit calls, the
// completed server-side vulnerability result.
type Result struct {
	ProjectPath string
	TaskID      string
	SubtaskID   string
	Modules     []model.Module
	Warnings    []scanerr.Param
	Audit       *model.ScanResultResponse
}

// Client performs authenticated Murphysec audits. Create one client per
// credential and reuse it across calls.
type Client struct {
	apiClient *api.Client
}

// NewClient creates an audit client without changing Murphysec process-global
// configuration.
func NewClient(config Config) (*Client, error) {
	if strings.TrimSpace(config.Token) == "" {
		return nil, ErrMissingToken
	}
	if config.Logger == nil {
		config.Logger = zap.NewNop()
	}
	client, err := (&api.Config{
		ServerURL:          config.ServerURL,
		Logger:             config.Logger,
		EnableNetworkDebug: config.EnableNetworkDebug,
		Token:              config.Token,
		AllowInsecure:      config.AllowInsecure,
		Ctx:                context.Background(),
	}).Build()
	if err != nil {
		return nil, fmt.Errorf("sca: configure API client: %w", err)
	}
	return &Client{apiClient: client}, nil
}

// Scan analyzes a local project and returns its dependency modules. It does
// not contact the audit service and can be used to produce an SBOM offline.
func Scan(ctx context.Context, options Options) (*Result, error) {
	ctx = normalizedContext(ctx)
	path, err := projectPath(options.Path)
	if err != nil {
		return nil, err
	}
	ctx = scanerr.WithCtx(ctx)
	ctx = withMavenCommand(ctx, options.MavenCommand)
	task := newScanTask(path, options)
	ctx = model.WithScanTask(ctx, task)
	err = inspect(ctx)
	return newResult(task, ctx), err
}

// Audit discovers project dependencies, submits them to Murphysec, starts the
// server-side check, and waits for its completed result. The caller's context
// controls API requests and result polling.
//
//	client, err := sca.NewClient(sca.Config{Token: token})
//	if err != nil {
//		return err
//	}
//	result, err := client.Audit(ctx, sca.Options{Path: projectDir, NoBuild: true})
//	if err != nil {
//		return err
//	}
//	for id, vulnerability := range result.Audit.VulnInfoMap {
//		_ = id
//		_ = vulnerability
//	}
func (c *Client) Audit(ctx context.Context, options Options) (*Result, error) {
	if c == nil || c.apiClient == nil {
		return nil, errors.New("sca: client is nil")
	}
	ctx = normalizedContext(ctx)
	path, err := projectPath(options.Path)
	if err != nil {
		return nil, err
	}
	ctx = scanerr.WithCtx(ctx)
	ctx = withMavenCommand(ctx, options.MavenCommand)
	client := c.apiClient.WithContext(ctx)

	request := &api.CreateSubTaskRequest{
		AccessType:      model.AccessTypeCli,
		ScanMode:        model.ScanModeSource,
		Dir:             path,
		IsBuild:         !options.NoBuild,
		IsDeep:          options.Deep,
		ProjectName:     options.ProjectName,
		ProjectsName:    options.ProjectsName,
		TeamId:          options.TeamID,
		ProjectTagNames: append([]string(nil), options.ProjectTags...),
		SkipSkillScan:   options.SkipSkillScan,
		Distribution:    options.Distribution,
	}
	if request.ProjectName == "" {
		request.ProjectName = filepath.Base(path)
	}
	if summary, summaryErr := gitinfo.GetSummary(ctx, path); summaryErr == nil {
		request.Addr = stringPointer(summary.RemoteAddr)
		request.Author = stringPointer(summary.AuthorEmail)
		request.Commit = stringPointer(summary.CommitHash)
		request.Message = stringPointer(summary.CommitMessage)
		request.PushTime = timePointer(summary.CommitTime)
		if options.Branch == "" {
			request.Branch = stringPointer(summary.BranchName)
		}
	}
	if options.Branch != "" {
		request.Branch = stringPointer(options.Branch)
	}

	created, err := api.CreateSubTask(client, request)
	if err != nil {
		return nil, fmt.Errorf("sca: create audit task: %w", err)
	}
	task := newScanTask(path, options)
	task.TaskId = created.TaskID
	task.SubtaskId = created.SubtaskID
	task.SubtaskName = request.ProjectName
	task.MaxSbomVersion = created.MaxSbomVersion
	ctx = model.WithScanTask(ctx, task)

	if err = inspect(ctx); err != nil {
		return newResult(task, ctx), err
	}
	if err = api.SubmitSBOMWithoutFile(ctx, client); err != nil {
		return newResult(task, ctx), fmt.Errorf("sca: submit dependency data: %w", err)
	}
	if err = api.StartCheck(client, task); err != nil {
		return newResult(task, ctx), fmt.Errorf("sca: start audit: %w", err)
	}
	audit, err := api.QueryResult(ctx, client, task.SubtaskId)
	if err != nil {
		return newResult(task, ctx), fmt.Errorf("sca: query audit result: %w", err)
	}
	task.Result = audit
	return newResult(task, ctx), nil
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
		ProjectPath:   path,
		AccessType:    model.AccessTypeCli,
		Mode:          model.ScanModeSource,
		IsNoBuild:     options.NoBuild,
		IsAutonomous:  false,
		SkipSkillScan: options.SkipSkillScan,
	}
}

func newResult(task *model.ScanTask, ctx context.Context) *Result {
	if task.Modules == nil {
		task.Modules = make([]model.Module, 0)
	}
	return &Result{
		ProjectPath: task.ProjectPath,
		TaskID:      task.TaskId,
		SubtaskID:   task.SubtaskId,
		Modules:     task.Modules,
		Warnings:    scanerr.GetAll(ctx),
		Audit:       task.Result,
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

func stringPointer(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func timePointer(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	return &value
}
