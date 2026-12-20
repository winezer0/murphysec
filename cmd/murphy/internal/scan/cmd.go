package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
	"github.com/winezer0/murphysec/v3/cmd/murphy/internal/common"
	"github.com/winezer0/murphysec/v3/infra/exitcode"
	"github.com/winezer0/murphysec/v3/infra/ui"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/module/gradle"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/toolver"
)

const (
	localOutputHelp         = "local SBOM format: msdx1.1+json or spdx-json; no remote audit is performed"
	missingSBOMFormat       = "error: specify --sbom-format (supported: %s, %s), or use sbom for SPDX output\n"
	invalidProjectDirectory = "project path must be an existing directory"
)

var (
	buildMode               = model.BuildAuto
	sbomOutputConfig        string
	sbomOutputType          common.SBOMFormatFlag
	mavenModuleName         []string
	gradleProjectFilter     gradle.ProjectFilter
	mavenCommand            string
	skipSkills              bool
	scanProcess             bool
	disableWindowsPatchScan bool
	windowsPatchScanTimeout int
)

func sourceFlags(cmd *cobra.Command) {
	cmd.Flags().Var(&buildMode, "build", "external tools: off, auto (default), or on; independent of metadata networking")
	cmd.Flags().BoolVar(&excludeDevDeps, "exclude-dev", false, "omit dev/test/provided dependencies from the SBOM")
	cmd.Flags().BoolVar(&directOnlyDeps, "direct-only", false, "omit transitive dependencies from the SBOM")
	cmd.Flags().StringArrayVar(&mavenModuleName, "maven-module-name", nil, "retain selected Maven modules")
	cmd.Flags().StringVar(&mavenCommand, "maven-command", "", "Maven executable path")
	cmd.Flags().StringVar(&toolver.Default.Maven.MavenSettingPath, "maven-settings", "", "Maven settings path")
	cmd.Flags().StringArrayVar(&toolver.Default.Maven.AdditionalPrependArgs, "maven-prepend-arg", nil, "prepend a Maven argument; repeatable")
	cmd.Flags().StringArrayVar(&toolver.Default.Maven.AdditionalArgs, "maven-arg", nil, "append a Maven argument; repeatable")
	cmd.Flags().StringArrayVar(&gradleProjectFilter.ProjectNames, "gradle-project-name", nil, "retain selected Gradle projects")
	cmd.Flags().BoolVar(&skipSkills, "skip-skills", false, "disable local Skills scanning")
}

func outputFlags(cmd *cobra.Command) {
	cmd.Flags().Var(&sbomOutputType, "sbom-format", localOutputHelp)
	cmd.Flags().StringVar(&sbomOutputConfig, "sbom-output", "-", "SBOM output path; - writes stdout")
}

// DfCmd creates the local source dependency/SBOM export command.
func DfCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "dfscan <DIR>", Short: "Resolve local source dependencies and export an SBOM", Args: cobra.ExactArgs(1), Run: dfScanRun}
	sourceFlags(cmd)
	outputFlags(cmd)
	return cmd
}

// EnvCmd preserves local installed-environment SBOM collection.
func EnvCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "envscan", Short: "Export installed environment components as a local SBOM", Args: cobra.NoArgs, Run: envScanRun}
	outputFlags(cmd)
	cmd.Flags().BoolVar(&scanProcess, "scan-process", false, "include running process components")
	cmd.Flags().BoolVar(&disableWindowsPatchScan, "disable-windows-patch-scan", false, "skip installed Windows patches")
	cmd.Flags().IntVar(&windowsPatchScanTimeout, "windows-patch-scan-timeout", 60, "Windows patch scan timeout in seconds")
	return cmd
}

func requireSBOMFormat(_ *cobra.Command) bool {
	if sbomOutputType.Valid {
		return true
	}
	fmt.Fprintf(os.Stderr, missingSBOMFormat, common.SBOMFormatMSDX, common.SBOMFormatSPDX)
	exitcode.Set(sbomExitFailure)
	return false
}

func localContext(cmd *cobra.Command) (context.Context, error) {
	ctx := ui.With(cmd.Context(), ui.None)
	ctx = scanerr.WithCtx(ctx)
	ctx, err := common.InitLogger(ctx)
	if err != nil {
		exitcode.Set(sbomExitFailure)
	}
	return ctx, err
}

func dfScanRun(cmd *cobra.Command, args []string) {
	if !requireSBOMFormat(cmd) {
		return
	}
	dir, err := filepath.Abs(args[0])
	if err == nil {
		var info os.FileInfo
		info, err = os.Stat(dir)
		if err == nil && !info.IsDir() {
			err = errors.New(invalidProjectDirectory)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		exitcode.Set(sbomExitFailure)
		return
	}
	ctx, err := localContext(cmd)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return
	}
	if cmd.Flags().Changed("maven-command") {
		ctx = toolver.WithMavenCommandOverride(ctx, mavenCommand)
	}
	ctx = context.WithValue(ctx, gradle.ProjectFilterCtxKey, gradleProjectFilter)
	scanSbomOnly(ctx, dir)
}

func envScanRun(cmd *cobra.Command, _ []string) {
	if !requireSBOMFormat(cmd) {
		return
	}
	ctx, err := localContext(cmd)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return
	}
	timeout := time.Duration(windowsPatchScanTimeout) * time.Second
	if disableWindowsPatchScan || windowsPatchScanTimeout < 1 {
		timeout = 0
	}
	task, err := envScanSbomOnly(ctx, timeout)
	warnings := scanWarningDetails(ctx)
	code := sbomScanExitCode(task, err, warnings)
	exitcode.Set(code)
	reportSBOMScanOutcome(code, err, warnings)
	doSBOMOnlyPrint(ctx, task)
}
