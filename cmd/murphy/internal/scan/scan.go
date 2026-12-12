package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/winezer0/murphysec/v3/api"
	"github.com/winezer0/murphysec/v3/chunkupload"
	"github.com/winezer0/murphysec/v3/cmd/murphy/internal/common"
	"github.com/winezer0/murphysec/v3/cmd/murphy/internal/cv"
	"github.com/winezer0/murphysec/v3/collect"
	"github.com/winezer0/murphysec/v3/env"
	"github.com/winezer0/murphysec/v3/envinspection"
	"github.com/winezer0/murphysec/v3/gitinfo"
	"github.com/winezer0/murphysec/v3/infra/exitcode"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/infra/ref"
	"github.com/winezer0/murphysec/v3/inspector"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/sca"
	"github.com/winezer0/murphysec/v3/utils"
	"github.com/winezer0/murphysec/v3/utils/must"
	"go.uber.org/zap"
)

func envScanSbomOnly(ctx context.Context, windowsPatchScanTimeout time.Duration) (task *model.ScanTask, e error) {
	task = &model.ScanTask{}
	ctx = model.WithScanTask(ctx, task)
	e = envinspection.InspectEnv(ctx, scanProcess, windowsPatchScanTimeout)
	return
}

func envScan(ctx context.Context, windowsPatchScanTimeout time.Duration) (task *model.ScanTask, e error) {
	logger := logctx.Use(ctx).Sugar()
	cv.DisplayScanning(ctx)
	var createSubtask api.CreateSubTaskRequest
	createSubtask.AccessType = model.AccessTypeCli
	createSubtask.ScanMode = model.ScanModeSource
	createSubtask.TeamId = common.CliTeamIdOverride
	createSubtask.ProjectName = projectNameCli
	createSubtask.ProjectsName = projectsNameCli
	var hn, _ = os.Hostname()
	createSubtask.Dir = fmt.Sprintf("HostEnv/%s(%s)", hn, utils.GetOutBoundIP())
	createSubtask.ProjectTagNames = projectTagNames
	createSubtask.SkipSkillScan = skipSkills
	if createSubtask.ProjectTagNames == nil {
		createSubtask.ProjectTagNames = make([]string, 0)
	}
	for _, it := range createSubtask.ProjectTagNames {
		if len([]rune(it)) > 10 {
			e = errors.New("请输入10个字符以内的项目标签")
			cv.DisplayInitializeFailed(ctx, e)
			return
		}
	}
	createSubtask.ExtraData = &extraData
	if webhookAddr != "" {
		createSubtask.WebhookAddr = ref.OmitZero(webhookAddr)
		createSubtask.WebhookMode = ref.OmitZero(webhookMode.String())
		// parse and set webhook token
		if len(webhookToken) > 0 {
			headers, err := common.ParseWebhookToken(webhookToken)
			if err != nil {
				cv.DisplayInitializeFailed(ctx, err)
				return
			}
			createSubtask.NoticeApiHeaders = headers
		}
	}

	createTaskResp, e := api.CreateSubTask(api.DefaultClient(), &createSubtask)
	if errors.Is(e, api.ErrTLSError) {
		cv.DisplayTLSNotice(ctx)
		return
	}
	if e != nil {
		cv.DisplayCreateSubtaskErr(ctx, e)
		return
	}
	logger.Infof("subtask created, %s / %s", createTaskResp.TaskID, createTaskResp.SubtaskID)
	if onlyTaskId {
		fmt.Println("subtask_id=", createTaskResp.SubtaskID)
	}
	cv.DisplayAlertMessage(ctx, createTaskResp.AlertMessage)
	cv.DisplaySubtaskCreated(ctx, createTaskResp.ProjectsName, createTaskResp.SubtaskID)
	// create task object
	task = &model.ScanTask{
		Mode:          createSubtask.ScanMode,
		AccessType:    createSubtask.AccessType,
		TaskId:        createTaskResp.TaskID,
		SubtaskId:     createTaskResp.SubtaskID,
		SkipSkillScan: createSubtask.SkipSkillScan,
		SubtaskName:   createSubtask.ProjectName,

		MaxSbomVersion: createTaskResp.MaxSbomVersion,
	}
	ctx = model.WithScanTask(ctx, task)
	e = envinspection.InspectEnv(ctx, scanProcess, windowsPatchScanTimeout)
	if e != nil {
		cv.DisplayScanFailed(ctx, e)
		return
	}
	// submit SBOM
	e = api.SubmitSBOM(ctx, api.DefaultClient())
	if e != nil {
		cv.DisplaySubmitSBOMErr(ctx, e)
		return
	}
	// start check
	e = api.StartCheck(api.DefaultClient(), task)
	if e != nil {
		cv.DisplayStartCheckErr(ctx, e)
		return
	}
	_, e = postScanHook(ctx)
	return
}

func postScanHook(ctx context.Context) (a any, e error) {
	if env.NoWait {
		return nil, inspector.ErrNoWait
	}
	var task = model.UseScanTask(ctx)
	// query result
	cv.DisplayWaitingResponse(ctx)
	defer cv.DisplayStatusClear(ctx)
	var result *model.ScanResultResponse
	result, e = api.QueryResult(ctx, api.DefaultClient(), task.SubtaskId)
	task.Result = result
	if e != nil {
		cv.DisplayScanFailed(ctx, e)
		return nil, e
	}
	cv.DisplayReportUrl(ctx, *result)
	cv.DisplayStatusClear(ctx)
	cv.DisplayScanResultSummary(ctx, result.RelyNum, result.LeakNum, len(result.VulnInfoMap), result.ScanWarnings)
	return
}

func scanSbomOnly(ctx context.Context, dir string) {
	var task = &model.ScanTask{
		ProjectPath: dir,
		// --no-build has to reach the inspectors: maven, go_mod and nuget all
		// consult IsNoBuild before shelling out. Without this the flag was
		// accepted and ignored on the SBOM path, so an air-gapped run still
		// tried to build (and took ~12x longer when mvn was on PATH).
		IsNoBuild: noBuild,
	}
	ctx = model.WithScanTask(ctx, task)
	err := sca.ScanTask(ctx, task)
	warnings := scanWarningDetails(ctx)
	code := sbomScanExitCode(task, err, warnings)
	exitcode.Set(code)
	reportSBOMScanOutcome(code, err, warnings)
	doSBOMOnlyPrint(ctx, task)
}

func scan(ctx context.Context, dir string, accessType model.AccessType, mode model.ScanMode) (*model.ScanTask, error) {
	must.NotNil(ctx)
	must.True(filepath.IsAbs(dir))
	must.True(accessType.Valid())
	if mode == model.ScanModeSource {
		return auditSource(ctx, dir, accessType)
	}

	var (
		e      error
		logger = logctx.Use(ctx).Sugar()
	)
	logger.Infof("Scan dir: %s", dir)
	cv.DisplayScanning(ctx)
	defer cv.DisplayStatusClear(ctx)

	var createSubtask api.CreateSubTaskRequest
	createSubtask.AccessType = accessType
	createSubtask.ScanMode = mode
	createSubtask.Dir = dir
	createSubtask.IsBuild = !noBuild
	createSubtask.IsDeep = isDeep
	createSubtask.TeamId = common.CliTeamIdOverride
	createSubtask.ProjectName = projectNameCli
	createSubtask.ProjectsName = projectsNameCli
	createSubtask.PackagePrivateId = privateSourceId
	createSubtask.PackagePrivateName = privateSourceName
	createSubtask.ProjectTagNames = projectTagNames
	createSubtask.IsAutonomous = scanCodeHash
	createSubtask.SkipSkillScan = skipSkills
	createSubtask.Distribution = distribution.String()

	if createSubtask.ProjectTagNames == nil {
		createSubtask.ProjectTagNames = make([]string, 0)
	}
	for _, it := range createSubtask.ProjectTagNames {
		if len([]rune(it)) > 10 {
			e = errors.New("请输入10个字符以内的项目标签")
			cv.DisplayInitializeFailed(ctx, e)
			return nil, e
		}
	}
	if webhookAddr != "" {
		createSubtask.WebhookAddr = ref.OmitZero(webhookAddr)
		createSubtask.WebhookMode = ref.OmitZero(webhookMode.String())
		// parse and set webhook token
		if len(webhookToken) > 0 {
			logger.Infof("parse webhook token: %+v", webhookToken)
			headers, err := common.ParseWebhookToken(webhookToken)
			if err != nil {
				cv.DisplayInitializeFailed(ctx, err)
				return nil, err
			}
			createSubtask.NoticeApiHeaders = headers
		}
	}
	createSubtask.ExtraData = ref.OmitZero(extraData)

	// get git info
	var gitSummary *gitinfo.Summary
	gitSummary, e = gitinfo.GetSummary(ctx, dir)
	if e != nil {
		logger.Warnf("get git info failed: %v", e)
	} else {
		assignGitInfoToCreateSubtaskReq(&createSubtask, gitSummary)
	}
	if branch != "" {
		createSubtask.Branch = &branch
	}

	// call API
	createTaskResp, e := api.CreateSubTask(api.DefaultClient(), &createSubtask)
	if errors.Is(e, api.ErrTLSError) {
		cv.DisplayTLSNotice(ctx)
		return nil, e
	}
	if e != nil {
		cv.DisplayCreateSubtaskErr(ctx, e)
		return nil, e
	}
	logger.Infof("subtask created, %s / %s", createTaskResp.TaskID, createTaskResp.SubtaskID)
	if onlyTaskId {
		fmt.Println("subtask_id=", createTaskResp.SubtaskID)
	}
	cv.DisplayAlertMessage(ctx, createTaskResp.AlertMessage)
	cv.DisplaySubtaskCreated(ctx, createTaskResp.ProjectsName, createTaskResp.SubtaskID)
	// create task object
	task := &model.ScanTask{
		Mode:            mode,
		AccessType:      accessType,
		ProjectPath:     dir,
		TaskId:          createTaskResp.TaskID,
		SubtaskId:       createTaskResp.SubtaskID,
		SkipSkillScan:   createSubtask.SkipSkillScan,
		SubtaskName:     createSubtask.ProjectName,
		MavenSourceId:   privateSourceId,
		MavenSourceName: privateSourceName,
		IsNoBuild:       noBuild,
		IsAutonomous:    scanCodeHash,
		MavenModuleName: mavenModuleName,
		MaxSbomVersion:  createTaskResp.MaxSbomVersion,
	}
	if gitSummary != nil {
		task.GitUrl = gitSummary.RemoteAddr
	}

	ctx = model.WithScanTask(ctx, task)
	if task.Mode != model.ScanModeSource || isDeep {
		cv.DisplayUploading(ctx)
		var filter = chunkupload.DiscardDot
		if binaryOnly {
			filter = chunkupload.BinaryOnly
		}
		e = chunkupload.UploadDirectory(ctx, task.ProjectPath, filter, chunkupload.Params{
			SubtaskId: task.SubtaskId,
		}, concurrentNumber)
		if e != nil {
			cv.DisplayUploadErr(ctx, e)
			return nil, e
		}
	}

	// start check
	e = api.StartCheck(api.DefaultClient(), task)
	if e != nil {
		cv.DisplayStartCheckErr(ctx, e)
		return nil, e
	}

	if onlyTaskId {
		return task, nil
	}
	// 收集贡献者信息
	cu, e := collect.CollectDir(ctx, task.ProjectPath)
	if e != nil {
		logger.Warn("收集贡献者信息失败", zap.Error(e))
	} else {
		cu.RepoInfo.SubtaskId = createTaskResp.SubtaskID
		api.ReportCollectedContributors(ctx, api.DefaultClient(), cu)
		logger.Info("报送贡献者信息成功")
	}
	_, e = postScanHook(ctx)
	return task, e
}

func auditSource(ctx context.Context, dir string, accessType model.AccessType) (*model.ScanTask, error) {
	logger := logctx.Use(ctx).Sugar()
	cv.DisplayScanning(ctx)
	defer cv.DisplayStatusClear(ctx)

	client, err := sca.NewClientWithAPI(api.DefaultClient())
	if err != nil {
		return nil, err
	}
	var webhookHeaders []api.NoticeApiHeadersArray
	if webhookAddr != "" && len(webhookToken) > 0 {
		webhookHeaders, err = common.ParseWebhookToken(webhookToken)
		if err != nil {
			cv.DisplayInitializeFailed(ctx, err)
			return nil, err
		}
	}

	result, err := client.Audit(ctx, sca.Options{
		Path:                dir,
		AccessType:          accessType,
		ProjectName:         projectNameCli,
		ProjectsName:        projectsNameCli,
		TeamID:              common.CliTeamIdOverride,
		Branch:              branch,
		ProjectTags:         projectTagNames,
		MavenSourceID:       privateSourceId,
		MavenSourceName:     privateSourceName,
		MavenModuleNames:    mavenModuleName,
		GradleProjectNames:  gradleProjectFilter.ProjectNames,
		NoBuild:             noBuild,
		Deep:                isDeep,
		SkipSkillScan:       skipSkills,
		ScanCodeHash:        scanCodeHash,
		BinaryOnly:          binaryOnly,
		WebhookAddr:         webhookAddr,
		WebhookMode:         webhookMode.String(),
		WebhookHeaders:      webhookHeaders,
		ExtraData:           extraData,
		Distribution:        distribution.String(),
		MavenCommand:        mavenCommand,
		UploadConcurrency:   concurrentNumber,
		OnlyTaskID:          onlyTaskId,
		NoWait:              env.NoWait,
		CollectContributors: true,
	})
	if err != nil {
		if errors.Is(err, api.ErrTLSError) {
			cv.DisplayTLSNotice(ctx)
		}
		cv.DisplayScanFailed(ctx, err)
		return nil, err
	}
	if result == nil || result.Task == nil {
		return nil, errors.New("sca audit returned no task")
	}
	task := result.Task
	logger.Infof("subtask created, %s / %s", task.TaskId, task.SubtaskId)
	cv.DisplayAlertMessage(ctx, result.AlertMessage)
	cv.DisplaySubtaskCreated(ctx, result.ProjectsName, task.SubtaskId)
	if onlyTaskId {
		fmt.Println("subtask_id=", task.SubtaskId)
		return task, nil
	}
	if env.NoWait {
		return task, inspector.ErrNoWait
	}
	if result.Audit != nil {
		cv.DisplayReportUrl(ctx, *result.Audit)
		cv.DisplayStatusClear(ctx)
		cv.DisplayScanResultSummary(ctx, result.Audit.RelyNum, result.Audit.LeakNum, len(result.Audit.VulnInfoMap), result.Audit.ScanWarnings)
	}
	return task, nil
}

func assignGitInfoToCreateSubtaskReq(createSubtask *api.CreateSubTaskRequest, gitSummary *gitinfo.Summary) {
	createSubtask.Addr = ref.OmitZero(gitSummary.RemoteAddr)
	createSubtask.Author = ref.OmitZero(gitSummary.AuthorEmail)
	createSubtask.Branch = ref.OmitZero(gitSummary.BranchName)
	createSubtask.PushTime = ref.OmitZero(gitSummary.CommitTime)
	createSubtask.Commit = ref.OmitZero(gitSummary.CommitHash)
	createSubtask.Message = ref.OmitZero(gitSummary.CommitMessage)
}
