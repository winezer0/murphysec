// Package sca exposes Murphysec dependency scanning and vulnerability auditing
// to Go applications.
//
// Offline callers can scan a project and write SPDX without creating files:
//
//	result, err := sca.Scan(ctx, sca.Options{Path: projectDir, Build: model.BuildOff})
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

	"github.com/winezer0/murphysec/v3/api"
	"github.com/winezer0/murphysec/v3/chunkupload"
	"github.com/winezer0/murphysec/v3/codehash"
	"github.com/winezer0/murphysec/v3/collect"
	"github.com/winezer0/murphysec/v3/gitinfo"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/inspector"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/module/gradle"
	"github.com/winezer0/murphysec/v3/projectlicense"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/toolver"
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
	Path                string
	AccessType          model.AccessType
	ProjectName         string
	ProjectsName        string
	TeamID              string
	Branch              string
	ProjectTags         []string
	MavenSourceID       string
	MavenSourceName     string
	MavenModuleNames    []string
	GradleProjectNames  []string
	Build               model.BuildMode
	Deep                bool
	SkipSkillScan       bool
	ScanCodeHash        bool
	BinaryOnly          bool
	WebhookAddr         string
	WebhookMode         string
	WebhookHeaders      []api.NoticeApiHeadersArray
	ExtraData           string
	Distribution        string
	MavenCommand        string
	UploadConcurrency   int
	OnlyTaskID          bool
	NoWait              bool
	CollectContributors bool
}

// Result contains the discovered dependency modules and, for Audit calls, the
// completed server-side vulnerability result.
type Result struct {
	ProjectPath  string
	TaskID       string
	SubtaskID    string
	ProjectsName string
	AlertMessage string
	Modules      []model.Module
	Warnings     []scanerr.Param
	Audit        *model.ScanResultResponse
	Task         *model.ScanTask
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

// NewClientWithAPI wraps an already configured API client, for example one
// initialized by the CLI. The caller retains ownership of the API client.
func NewClientWithAPI(client *api.Client) (*Client, error) {
	if client == nil {
		return nil, errors.New("sca: API client is nil")
	}
	return &Client{apiClient: client}, nil
}

// Scan analyzes a local project and returns its dependency modules. It does
// not contact the audit service and can be used to produce an SBOM offline.
func Scan(ctx context.Context, options Options) (*Result, error) {
	if err := options.Build.Validate(); err != nil {
		return nil, err
	}
	ctx = normalizedContext(ctx)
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
// Attach a scanerr context before calling when warnings must be forwarded to
// an upload API.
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
	return inspect(ctx)
}

// Audit discovers project dependencies, submits them to Murphysec, starts the
// server-side check, and waits for its completed result. The caller's context
// controls API requests and result polling.
//
//	client, err := sca.NewClient(sca.Config{Token: token})
//	if err != nil {
//		return err
//	}
//	result, err := client.Audit(ctx, sca.Options{Path: projectDir, Build: model.BuildOff})
//	if err != nil {
//		return err
//	}
//	for id, vulnerability := range result.Audit.VulnInfoMap {
//		_ = id
//		_ = vulnerability
//	}
func (c *Client) Audit(ctx context.Context, options Options) (*Result, error) {
	if err := options.Build.Validate(); err != nil {
		return nil, err
	}
	if c == nil || c.apiClient == nil {
		return nil, errors.New("sca: client is nil")
	}
	ctx = normalizedContext(ctx)
	path, err := projectPath(options.Path)
	if err != nil {
		return nil, err
	}
	ctx = scanerr.WithCtx(ctx)
	ctx = withOptionsContext(ctx, options)
	client := c.apiClient.WithContext(ctx)
	if err := validateProjectTags(options.ProjectTags); err != nil {
		return nil, err
	}
	accessType := options.AccessType
	if accessType == "" {
		accessType = model.AccessTypeCli
	}

	request := &api.CreateSubTaskRequest{
		AccessType:         accessType,
		ScanMode:           model.ScanModeSource,
		Dir:                path,
		IsBuild:            options.Build != model.BuildOff,
		IsDeep:             options.Deep,
		ProjectName:        options.ProjectName,
		ProjectsName:       options.ProjectsName,
		TeamId:             options.TeamID,
		ProjectTagNames:    append([]string(nil), options.ProjectTags...),
		SkipSkillScan:      options.SkipSkillScan,
		IsAutonomous:       options.ScanCodeHash,
		PackagePrivateId:   options.MavenSourceID,
		PackagePrivateName: options.MavenSourceName,
		WebhookAddr:        stringPointer(options.WebhookAddr),
		WebhookMode:        stringPointer(options.WebhookMode),
		NoticeApiHeaders:   append([]api.NoticeApiHeadersArray(nil), options.WebhookHeaders...),
		ExtraData:          stringPointer(options.ExtraData),
		Distribution:       options.Distribution,
	}
	if request.ProjectName == "" {
		request.ProjectName = filepath.Base(path)
	}
	var gitSummary *gitinfo.Summary
	if summary, summaryErr := gitinfo.GetSummary(ctx, path); summaryErr == nil {
		gitSummary = summary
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
	task.GitUrl = ""
	if gitSummary != nil {
		task.GitUrl = gitSummary.RemoteAddr
	}
	ctx = model.WithScanTask(ctx, task)
	result := func() *Result {
		r := newResult(task, ctx)
		r.ProjectsName = created.ProjectsName
		r.AlertMessage = created.AlertMessage
		return r
	}
	task.MavenSourceId = options.MavenSourceID
	task.MavenSourceName = options.MavenSourceName
	if options.ScanCodeHash {
		codehash.ScanWithClient(ctx, client)
	}
	if err = ScanTask(ctx, task); err != nil {
		return result(), err
	}
	if err = api.SubmitSBOMWithoutFile(ctx, client); err != nil {
		return result(), fmt.Errorf("sca: submit dependency data: %w", err)
	}
	if options.Deep {
		filter := chunkupload.DiscardDot
		if options.BinaryOnly {
			filter = chunkupload.BinaryOnly
		}
		concurrency := options.UploadConcurrency
		if concurrency < 1 {
			concurrency = 1
		}
		if err = chunkupload.UploadDirectoryWithClient(ctx, client, path, filter, chunkupload.Params{
			TaskId: task.TaskId, SubtaskId: task.SubtaskId,
		}, concurrency); err != nil {
			return result(), fmt.Errorf("sca: upload project files: %w", err)
		}
	}
	if err = api.StartCheck(client, task); err != nil {
		return result(), fmt.Errorf("sca: start audit: %w", err)
	}
	if options.OnlyTaskID {
		return result(), nil
	}
	if options.CollectContributors {
		if contributors, collectErr := collect.CollectDir(ctx, task.ProjectPath); collectErr == nil {
			contributors.RepoInfo.SubtaskId = task.SubtaskId
			api.ReportCollectedContributors(ctx, client, contributors)
		} else {
			logctx.Use(ctx).Sugar().Warnf("collect contributors failed: %v", collectErr)
		}
	}
	if options.NoWait {
		return result(), nil
	}
	audit, err := api.QueryResult(ctx, client, task.SubtaskId)
	if err != nil {
		return result(), fmt.Errorf("sca: query audit result: %w", err)
	}
	task.Result = audit
	return result(), nil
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
	accessType := options.AccessType
	if accessType == "" {
		accessType = model.AccessTypeCli
	}
	return &model.ScanTask{
		ProjectPath:     path,
		AccessType:      accessType,
		Mode:            model.ScanModeSource,
		Build:           options.Build,
		IsAutonomous:    options.ScanCodeHash,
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
		TaskID:      task.TaskId,
		SubtaskID:   task.SubtaskId,
		Modules:     task.Modules,
		Warnings:    scanerr.GetAll(ctx),
		Audit:       task.Result,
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
	ctx = withMavenCommand(ctx, options.MavenCommand)
	if len(options.GradleProjectNames) > 0 {
		ctx = context.WithValue(ctx, gradle.ProjectFilterCtxKey, gradle.ProjectFilter{
			ProjectNames: append([]string(nil), options.GradleProjectNames...),
		})
	}
	return ctx
}

func validateProjectTags(tags []string) error {
	for _, tag := range tags {
		if len([]rune(tag)) > 10 {
			return fmt.Errorf("sca: project tag must be at most 10 characters: %q", tag)
		}
	}
	return nil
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
