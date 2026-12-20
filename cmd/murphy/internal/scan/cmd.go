package scan

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/repeale/fp-go"
	"github.com/samber/lo"
	"github.com/spf13/cobra"
	"github.com/winezer0/murphysec/v3/api"
	"github.com/winezer0/murphysec/v3/cmd/murphy/internal/common"
	"github.com/winezer0/murphysec/v3/cmd/murphy/internal/cv"
	"github.com/winezer0/murphysec/v3/infra/exitcode"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/infra/ui"
	"github.com/winezer0/murphysec/v3/inspector"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/module/gradle"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/toolver"
	"github.com/winezer0/murphysec/v3/utils"
	"github.com/winezer0/murphysec/v3/utils/must"
)

var jsonOutput bool
var isDeep bool
var buildMode = model.BuildAuto
var projectNameCli string
var projectsNameCli string
var onlyTaskId bool
var privateSourceId string
var privateSourceName string
var projectTagNames []string
var concurrentNumber int
var sbomOutputConfig string
var sbomOutputType common.SBOMFormatFlag
var webhookAddr string
var webhookMode common.WebhookModeFlag
var skipSkills bool
var extraData string
var scanCodeHash bool
var gradleProjectFilter gradle.ProjectFilter
var branch string
var mavenModuleName []string
var binaryOnly bool
var scanProcess bool
var distribution common.DistributionFlag
var disableWindowsPatchScan bool
var windowsPatchScanTimeout int
var webhookToken []string
var mavenCommand string

func Cmd() *cobra.Command {
	var c cobra.Command
	c.Use = "scan <DIR>"
	c.Short = "Detects open source vulnerabilities by scanning various file types within the project"
	c.Args = cobra.ExactArgs(1)
	c.Run = scanRun
	c.Flags().BoolVar(&jsonOutput, "json", false, "output in json format")
	c.Flags().BoolVar(&isDeep, "deep", false, "enable enhanced deep insight, code features identification, vulnerability accessibility analysis")
	c.Flags().Var(&buildMode, "build", "external tools: off, auto (default), or on; independent of metadata networking")
	c.Flags().StringVar(&branch, "branch", "", "")
	c.Flags().StringVar(&projectNameCli, "project-name", "", "specify project name")
	c.Flags().StringVar(&projectsNameCli, "projects-name", "", "specify projects name(group)")
	c.Flags().BoolVar(&onlyTaskId, "only-task-id", false, "print task id after task created, the scan result will not be printed")
	c.Flags().StringVar(&privateSourceId, "maven-setting-id", "", "specify the id of the Maven settings.xml file used during the scan")
	c.Flags().StringVar(&privateSourceName, "maven-setting-name", "", "specify the name of the Maven settings.xml file used during the scan")
	c.Flags().StringArrayVar(&projectTagNames, "project-tag", make([]string, 0), "specify the tag of the project")
	c.Flags().IntVarP(&concurrentNumber, "max-concurrent-uploads", "j", 1, "Set the maximum number of parallel uploads.")
	c.Flags().StringVar(&webhookAddr, "webhook-addr", "", "specify the webhook address")
	c.Flags().Var(&webhookMode, "webhook-mode", "specify the webhook mode, currently supports: simple, full")
	c.Flags().Var(&distribution, "distribution", "specify the distribution, currently supports: external, internal, saas, open_source")
	c.Flags().StringVar(&extraData, "extra-data", "", "specify the extra data")
	c.Flags().BoolVar(&scanCodeHash, "scan-snippets", false, "Enable scanning of code snippets to detect SBOM and  vulnerabilities. Disabled by default")
	c.Flags().BoolVar(&binaryOnly, "binary-only", false, "only scan binary files, skip source code scanning")
	c.Flags().BoolVar(&skipSkills, "skip-skills", false, "disable Skills security scanning for this run")
	c.Flags().StringArrayVar(&toolver.Default.Maven.AdditionalPrependArgs, "maven-prepend-arg", []string{}, "Prepend an argument to the Maven command. Can be specified multiple times.")
	c.Flags().StringArrayVar(&toolver.Default.Maven.AdditionalArgs, "maven-arg", []string{}, "Append an argument to the Maven command. Can be specified multiple times.")
	c.Flags().StringVar(&toolver.Default.Maven.JdkVersion, "maven-jdk", "", "specify JDK version for Maven build")
	c.Flags().StringVar(&toolver.Default.Maven.MavenVersion, "maven-version", "", "specify Maven version for Maven build")
	c.Flags().StringVar(&mavenCommand, "maven-command", "", "specify the Maven executable path")
	// 多个入参： murphy scan ./project --webhook-token Authorization=Bearer123 --webhook-token X-Custom-Header=value
	c.Flags().StringArrayVar(&webhookToken, "webhook-token", make([]string, 0), "specify the webhook token in key=value format. Can be specified multiple times.")
	return &c
}

func DfCmd() *cobra.Command {
	var c cobra.Command
	c.Use = "dfscan <DIR>"
	c.Args = cobra.ExactArgs(1)
	c.Run = dfScanRun
	c.Short = "Detects open source vulnerabilities by scanning package management files"
	c.Flags().BoolVar(&jsonOutput, "json", false, "output in json format")
	c.Flags().BoolVar(&isDeep, "deep", false, "enable enhanced deep insight, code features identification, vulnerability accessibility analysis")
	c.Flags().Var(&buildMode, "build", "external tools: off, auto (default), or on; independent of metadata networking")
	c.Flags().StringVar(&branch, "branch", "", "")
	c.Flags().StringArrayVar(&mavenModuleName, "maven-module-name", make([]string, 0), "retains module")
	c.Flags().StringVar(&projectNameCli, "project-name", "", "specify project name")
	c.Flags().StringVar(&projectsNameCli, "projects-name", "", "specify projects name(group)")
	c.Flags().StringVar(&toolver.Default.Maven.MavenSettingPath, "maven-settings", "", "specify the path of maven settings")
	c.Flags().BoolVar(&onlyTaskId, "only-task-id", false, "print task id after task created, the scan result will not be printed")
	c.Flags().StringArrayVar(&projectTagNames, "project-tag", make([]string, 0), "specify the tag of the project")
	c.Flags().StringVar(&sbomOutputConfig, "sbom-output", "-", "Specify the SBOM output file path, use \"-\" to output to stdout")
	c.Flags().Var(&sbomOutputType, "sbom-format", "(Required for SBOM output) format to write: msdx1.1+json or spdx-json. "+
		"Passing this flag also runs offline: no API call, no token required")
	c.Flags().BoolVar(&excludeDevDeps, "exclude-dev", false, "omit dev/test/provided dependencies from the SBOM")
	c.Flags().BoolVar(&directOnlyDeps, "direct-only", false, "omit transitive dependencies from the SBOM")
	c.Flags().StringVar(&webhookAddr, "webhook-addr", "", "specify the webhook address")
	c.Flags().Var(&webhookMode, "webhook-mode", "specify the webhook mode, currently supports: simple, full(default)")
	c.Flags().Var(&distribution, "distribution", "specify the distribution, currently supports: external, internal, saas, open_source")
	c.Flags().StringVar(&extraData, "extra-data", "", "specify the extra data")
	c.Flags().BoolVar(&scanCodeHash, "scan-snippets", false, "Enable scanning of code snippets to detect SBOM and  vulnerabilities. Disabled by default")
	c.Flags().StringArrayVar(&gradleProjectFilter.ProjectNames, "gradle-project-name", make([]string, 0), "specify the name of the Gradle project")
	c.Flags().StringArrayVar(&toolver.Default.Maven.AdditionalPrependArgs, "maven-prepend-arg", []string{}, "Prepend an argument to the Maven command. Can be specified multiple times.")
	c.Flags().StringArrayVar(&toolver.Default.Maven.AdditionalArgs, "maven-arg", []string{}, "Append an argument to the Maven command. Can be specified multiple times.")
	c.Flags().StringVar(&mavenCommand, "maven-command", "", "specify the Maven executable path")
	c.Flags().StringArrayVar(&webhookToken, "webhook-token", make([]string, 0), "specify the webhook token in key=value format. Can be specified multiple times.")
	return &c
}

func EnvCmd() *cobra.Command {
	var c cobra.Command
	c.Use = "envscan"
	c.Run = envScanRun
	c.Short = "Detects open source vulnerabilities environment"
	c.Flags().BoolVar(&jsonOutput, "json", false, "output in json format")
	c.Flags().StringVar(&projectNameCli, "project-name", "", "specify project name")
	c.Flags().StringVar(&projectsNameCli, "projects-name", "", "specify projects name(group)")
	c.Flags().BoolVar(&onlyTaskId, "only-task-id", false, "print task id after task created, the scan result will not be printed")
	c.Flags().StringArrayVar(&projectTagNames, "project-tag", make([]string, 0), "specify the tag of the project")
	c.Flags().StringVar(&sbomOutputConfig, "sbom-output", "-", "Specify the SBOM output file path, use \"-\" to output to stdout")
	c.Flags().Var(&sbomOutputType, "sbom-format", "(Required for SBOM output) format to write: msdx1.1+json or spdx-json. "+
		"Passing this flag also runs offline: no API call, no token required")
	c.Flags().BoolVar(&excludeDevDeps, "exclude-dev", false, "omit dev/test/provided dependencies from the SBOM")
	c.Flags().BoolVar(&directOnlyDeps, "direct-only", false, "omit transitive dependencies from the SBOM")
	c.Flags().StringVar(&webhookAddr, "webhook-addr", "", "specify the webhook address")
	c.Flags().Var(&webhookMode, "webhook-mode", "specify the webhook mode, currently supports: simple, full(default)")
	c.Flags().StringVar(&extraData, "extra-data", "", "specify the extra data")
	c.Flags().BoolVar(&scanProcess, "scan-process", false, "Enable scanning of process to detect SBOM. Disabled by default")
	c.Flags().BoolVar(&disableWindowsPatchScan, "disable-windows-patch-scan", false, "Disable scanning of Windows patches. Enabled by default")
	c.Flags().IntVar(&windowsPatchScanTimeout, "windows-patch-scan-timeout", 60, "Timeout for Windows patch scan in seconds. Default is 60 seconds")
	c.Flags().StringArrayVar(&webhookToken, "webhook-token", make([]string, 0), "specify the webhook token in key=value format. Can be specified multiple times.")
	return &c
}

func commonInitNoAPI(ctx context.Context) (context.Context, error) {
	// init logging
	ctx, e := common.InitLogger(ctx)
	if e != nil {
		cv.DisplayInitializeFailed(ctx, e)
		reportIdeError(ctx, model.IDEStatusLogFileCreationError, e)
		exitcode.Set(sbomExitFailure)
		return nil, e
	}
	return ctx, nil
}

func commonInit(ctx context.Context) (context.Context, error) {
	// init logging
	ctx, e := common.InitLogger(ctx)
	if e != nil {
		cv.DisplayInitializeFailed(ctx, e)
		reportIdeError(ctx, model.IDEStatusLogFileCreationError, e)
		exitcode.Set(1)
		return nil, e
	}
	var logger = logctx.Use(ctx).Sugar()
	// init API
	e = common.InitAPIClient(ctx)
	if e != nil {
		cv.DisplayInitializeFailed(ctx, e)
		logger.Error(e)
		reportIdeError(ctx, model.IDEStatusAPIFail, e)
		exitcode.Set(1)
		return nil, e
	}
	return ctx, nil
}

func commonScanPreCheck(ctx context.Context, scanDir string) (string, error) {
	// get absolute path and check if a directory
	scanDir, e := filepath.Abs(scanDir)
	if e != nil {
		cv.DisplayScanInvalidPath(ctx, e)
		return "", e
	}
	if !utils.IsDir(scanDir) {
		cv.DisplayScanInvalidPathMustDir(ctx, nil)
		exitcode.Set(1)
		return "", fmt.Errorf("dir invalid")
	}
	return scanDir, nil
}

func withMavenCommandOverride(ctx context.Context, cmd *cobra.Command) context.Context {
	if cmd != nil && cmd.Flags().Changed("maven-command") {
		return toolver.WithMavenCommandOverride(ctx, mavenCommand)
	}
	return ctx
}

func scanRun(cmd *cobra.Command, args []string) {
	var ctx = context.TODO()
	ctx = withMavenCommandOverride(ctx, cmd)
	if jsonOutput {
		ctx = ui.With(ctx, ui.IDEA)
	} else {
		ctx = ui.With(ctx, ui.CLI)
	}
	scanDir := args[0]
	scanDir, e := commonScanPreCheck(ctx, scanDir)
	if e != nil {
		return
	}
	ctx, e = commonInit(ctx)
	if e != nil {
		return
	}
	logger := logctx.Use(ctx).Sugar()
	r, e := scan(ctx, scanDir, model.AccessTypeCli, model.ScanModeStandard)
	if errors.Is(e, inspector.ErrNoWait) {
		return
	}
	if e != nil {
		logger.Error(e)
		autoReportIde(ctx, e)
		exitcode.Set(1)
		return
	}
	if onlyTaskId {
		return
	}
	if jsonOutput {
		fmt.Println(string(must.A(json.MarshalIndent(model.GetIDEAOutput(r), "", "  "))))
	}
}

func envScanRun(cmd *cobra.Command, args []string) {
	var ctx = context.TODO()
	ctx = scanerr.WithCtx(ctx)
	if !requireSBOMFormat(cmd) {
		return
	}
	if sbomOutputType.Valid {
		ctx = ui.With(ctx, ui.None)
	} else if jsonOutput {
		ctx = ui.With(ctx, ui.IDEA)
	} else if onlyTaskId {
		ctx = ui.With(ctx, ui.None)
	} else {
		ctx = ui.With(ctx, ui.CLI)
	}
	var e error
	if sbomOutputType.Valid {
		ctx, e = commonInitNoAPI(ctx)
	} else {
		ctx, e = commonInit(ctx)
	}
	if e != nil {
		return
	}
	logger := logctx.Use(ctx).Sugar()
	var r *model.ScanTask
	if windowsPatchScanTimeout < 1 {
		windowsPatchScanTimeout = 0
	}
	var windowsPatchScanTimeoutDuration = time.Duration(windowsPatchScanTimeout) * time.Second
	if disableWindowsPatchScan {
		windowsPatchScanTimeoutDuration = 0
	}
	if sbomOutputType.Valid {
		r, e = envScanSbomOnly(ctx, windowsPatchScanTimeoutDuration)
		warnings := scanWarningDetails(ctx)
		code := sbomScanExitCode(r, e, warnings)
		exitcode.Set(code)
		reportSBOMScanOutcome(code, e, warnings)
		doSBOMOnlyPrint(ctx, r)
		return
	} else {
		r, e = envScan(ctx, windowsPatchScanTimeoutDuration)
	}
	if errors.Is(e, inspector.ErrNoWait) {
		return
	}
	if e != nil {
		logger.Error(e)
		autoReportIde(ctx, e)
		exitcode.Set(1)
		return
	}
	if onlyTaskId {
		return
	}
	if jsonOutput {
		fmt.Println(string(must.A(json.MarshalIndent(model.GetIDEAOutput(r), "", "  "))))
	}
}

// requireSBOMFormat reports whether the SBOM output flags are consistent.
//
// --sbom-format is what selects the offline SBOM-only path; it also switches
// the run away from the API. Asking for an output file without it therefore
// falls through to the online path, where the run dies on a missing token and
// the actual mistake (a forgotten flag) stays hidden. Fail early instead.
func requireSBOMFormat(cmd *cobra.Command) bool {
	if sbomOutputType.Valid || !cmd.Flags().Changed("sbom-output") {
		return true
	}
	fmt.Fprintf(os.Stderr,
		"error: --sbom-output requires --sbom-format (supported: %s, %s)\n",
		common.SBOMFormatMSDX, common.SBOMFormatSPDX)
	exitcode.Set(sbomExitFailure)
	return false
}

func dfScanRun(cmd *cobra.Command, args []string) {
	var ctx = context.TODO()
	ctx = withMavenCommandOverride(ctx, cmd)
	ctx = scanerr.WithCtx(ctx)
	if !requireSBOMFormat(cmd) {
		return
	}
	if sbomOutputType.Valid {
		ctx = ui.With(ctx, ui.None)
	} else if jsonOutput {
		ctx = ui.With(ctx, ui.IDEA)
	} else if onlyTaskId {
		ctx = ui.With(ctx, ui.None)
	} else {
		ctx = ui.With(ctx, ui.CLI)
	}

	scanDir := args[0]
	scanDir, e := commonScanPreCheck(ctx, scanDir)
	if e != nil {
		if sbomOutputType.Valid {
			// commonScanPreCheck is shared with online scan commands, where
			// errors retain the legacy code 1. SBOM-only scans use code 2 for
			// failures that produce no usable inventory.
			exitcode.Set(sbomExitFailure)
		}
		return
	}
	if sbomOutputType.Valid {
		ctx, e = commonInitNoAPI(ctx)
	} else {
		ctx, e = commonInit(ctx)
	}
	if e != nil {
		return
	}
	if sbomOutputType.Valid {
		scanSbomOnly(ctx, scanDir)
		return
	}
	logger := logctx.Use(ctx).Sugar()
	ctx = context.WithValue(ctx, gradle.ProjectFilterCtxKey, gradleProjectFilter)
	r, e := scan(ctx, scanDir, model.AccessTypeCli, model.ScanModeSource)
	if errors.Is(e, inspector.ErrNoWait) {
		return
	}
	if e != nil {
		logger.Error(e)
		autoReportIde(ctx, e)
		exitcode.Set(1)
		return
	}
	if onlyTaskId {
		return
	}
	if jsonOutput {
		fmt.Println(string(must.A(json.MarshalIndent(model.GetIDEAOutput(r), "", "  "))))
	}
}

func IdeaScan() *cobra.Command {
	var c cobra.Command
	c.Use = "ideascan <DIR>"
	c.Args = cobra.ExactArgs(1)
	c.Run = ideascanRun
	c.Hidden = true
	c.Flags().String("ide", "", "unused")
	must.M(c.Flags().MarkHidden("ide"))
	return &c
}

func ideascanRun(cmd *cobra.Command, args []string) {
	ctx := ui.With(context.TODO(), ui.IDEA)
	accessType := model.AccessTypeIdea
	scanDir := args[0]
	// get absolute path and check if a directory
	scanDir, e := filepath.Abs(scanDir)
	if e != nil {
		reportIdeError(ctx, model.IDEStatusScanDirInvalid, e)
		exitcode.Set(1)
		return
	}
	if !utils.IsDir(scanDir) {
		reportIdeError(ctx, model.IDEStatusScanDirInvalid, fmt.Errorf("not a dir"))
		exitcode.Set(1)
		return
	}

	// init logging
	ctx, e = common.InitLogger(ctx)
	if e != nil {
		reportIdeError(ctx, model.IDEStatusLogFileCreationError, e)
		exitcode.Set(1)
		return
	}
	var logger = logctx.Use(ctx).Sugar()

	// init API
	e = common.InitAPIClient(ctx)
	if e != nil {
		reportIdeError(ctx, model.IDEStatusAPIFail, e)
		logger.Error(e)
		exitcode.Set(1)
		return
	}

	task, e := scan(ctx, scanDir, accessType, model.ScanModeSource)
	if errors.Is(e, inspector.ErrNoWait) {
		return
	}
	if e != nil {
		autoReportIde(ctx, e)
		logger.Error(e)
		exitcode.Set(1)
		return
	}
	fmt.Println(string(must.A(json.MarshalIndent(model.GetIDEAOutput(task), "", "  "))))
}

type ideErrorResp struct {
	ErrCode model.IDEStatus `json:"err_code"`
	ErrMsg  string          `json:"err_msg"`
}

func autoReportIde(ctx context.Context, e error) {
	if errors.Is(e, api.ErrTokenInvalid) {
		reportIdeError(ctx, model.IDEStatusTokenInvalid, e)
		return
	}
	if errors.Is(e, api.ErrServerFail) {
		reportIdeError(ctx, model.IDEStatusServerFail, e)
		return
	}
	if errors.Is(e, api.ErrGeneralError) {
		reportIdeError(ctx, model.IDEStatusGeneralAPIError, e)
		return
	}
	if errors.Is(e, api.ErrRequest) {
		reportIdeError(ctx, model.IDEStatusAPIFail, e)
		return
	}
	reportIdeError(ctx, model.IDEStatusUnknownError, e)
}

func reportIdeError(ctx context.Context, status model.IDEStatus, e error) {
	if ui.Use(ctx) != ui.IDEA {
		return
	}
	resp := ideErrorResp{
		ErrCode: status,
		ErrMsg:  status.String(),
	}
	if e != nil {
		resp.ErrMsg = e.Error()
	}
	fmt.Println(string(must.A(json.MarshalIndent(resp, "", "  "))))
}

func doSBOMOnlyPrint(ctx context.Context, task *model.ScanTask) {
	// Apply the output filters before the tree is flattened, so a filtered
	// package is absent from both the component list and the relationships.
	filterModulesForSBOM(task.Modules)
	for i := range task.Modules {
		for j := range task.Modules[i].Dependencies {
			task.Modules[i].Dependencies[j].Postprocess()
		}
	}
	var logger = logctx.Use(ctx)
	_ = logger.Sync()
	if sbomOutputConfig == "" {
		panic("sbomOutputConfig == \"\"")
	}
	var writer io.Writer
	if sbomOutputConfig == "-" {
		writer = os.Stdout
	} else {
		f, e := os.OpenFile(sbomOutputConfig, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		if e != nil {
			panic(e)
		}
		writer = f
		defer func() {
			var e = f.Close()
			if e != nil {
				panic(e)
			}
		}()
	}
	var bufioWriter = bufio.NewWriter(writer)
	defer func() {
		must.M(bufioWriter.Flush())
	}()

	// SPDX 2.3. Unlike the msdx format it carries a purl per package, which is
	// what lets osv-scanner (and any other SBOM consumer) identify the package
	// instead of treating it as unscannable.
	if sbomOutputType.IsSPDX() {
		_, e := bufioWriter.Write(inspector.BuildSpdxWithNotes(task, scanWarningDetails(ctx)))
		must.M(e)
		return
	}

	var enc = json.NewEncoder(bufioWriter)
	enc.SetIndent("", "    ")
	if task.Modules == nil {
		task.Modules = make([]model.Module, 0)
	}
	must.M(enc.Encode(map[string]any{
		"modules":             task.Modules,
		"scan_warnings_codes": scanWarningCodes(ctx),
	}))
}

// scanWarningCodes returns the distinct degradation reasons recorded during the
// scan, e.g. "mvn_not_found". They belong in every SBOM format: a consumer that
// cannot tell a degraded graph from a complete one will trust an incomplete
// dependency list.
func scanWarningCodes(ctx context.Context) []string {
	return lo.Uniq(fp.Map(func(it scanerr.Param) string { return it.Kind })(scanerr.GetAll(ctx)))
}

func scanWarningDetails(ctx context.Context) []string {
	return lo.Uniq(fp.Map(func(it scanerr.Param) string {
		if it.Kind != scanerr.KindInspectorFailed || it.Content == "" {
			return it.Kind
		}
		return it.Kind + ": " + it.Content
	})(scanerr.GetAll(ctx)))
}
