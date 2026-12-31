package scan

import (
	"context"
	"encoding/json"
	"github.com/winezer0/scago/inventory"
	"os"
	"time"

	"github.com/spf13/cobra"
	"github.com/winezer0/murphysec/v3/cmd/murphy/internal/common"
	"github.com/winezer0/murphysec/v3/envinspection"
	"github.com/winezer0/murphysec/v3/infra/exitcode"
	"github.com/winezer0/murphysec/v3/infra/networkpolicy"
	"github.com/winezer0/murphysec/v3/infra/ui"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/sca"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/toolver"
	"github.com/winezer0/scago/dependencycache"
)

const (
	defaultSourceOutput     = "spdx.json"
	stdoutOutput            = "-"
	outputHelp              = "SBOM output path; - writes stdout"
	formatHelp              = "local SBOM format: spdx-json, msdx1.1+json, scago-inventory-json or scago-json"
	auditPublicFallbackFlag = "maven-audit-public-fallback"
	auditPublicFallbackHelp = "allow public release metadata after configured Maven audit routes fail; independent of build settings"
)

type outputOptions struct {
	path    string
	format  common.SBOMFormatFlag
	filters outputFilters
}

func (o *outputOptions) flags(cmd *cobra.Command, path string) {
	o.format = common.SBOMFormatFlag{Format: common.SBOMFormatSPDX}
	cmd.Flags().Var(&o.format, "format", formatHelp)
	cmd.Flags().StringVar(&o.path, "out", path, outputHelp)
	cmd.Flags().BoolVar(&o.filters.excludeDevDeps, "exclude-dev", false, "omit dependencies classified as development-only")
	cmd.Flags().BoolVar(&o.filters.directOnlyDeps, "direct-only", false, "omit transitive dependencies")
}

type sourceOptions struct {
	mavenEnvironmentPath string
	scan                 sca.Options
	output               outputOptions
	maven                toolver.Maven
}

// SbomScan creates the single source dependency and SBOM export command.
func SbomScan() *cobra.Command {
	o := &sourceOptions{scan: sca.Options{Build: model.BuildAuto}}
	cmd := &cobra.Command{Use: "sbom <DIR>", Short: "Resolve project dependencies and export a local SBOM", Args: cobra.ExactArgs(1), RunE: o.run}
	o.output.flags(cmd, defaultSourceOutput)
	cmd.Flags().Bool(inventory.FlagMavenTargetEvaluation, false, inventory.MavenTargetEvaluationHelp)
	cmd.Flags().Var(&o.scan.Build, "build", "external tools: off, auto (default), or on; independent of metadata networking")
	cmd.Flags().BoolVar(&o.scan.Offline, networkpolicy.FlagOffline, false, "disable built-in networking; external build tools use their own network settings")
	cmd.Flags().StringArrayVar(&o.scan.Maven.ModuleNames, "maven-module-name", nil, "retain selected Maven modules")
	cmd.Flags().StringArrayVar(&o.scan.GradleProjectNames, "gradle-project-name", nil, "retain selected Gradle projects")
	cmd.Flags().StringVar(&o.maven.MavenCommand, "maven-command", "", "Maven executable path")
	cmd.Flags().StringVar(&o.mavenEnvironmentPath, inventory.FlagMavenEnvironment, "", "explicit target Maven environment JSON file; empty fields remain unknown")
	cmd.Flags().StringVar(&o.scan.DependencyCache.Directory, dependencycache.FlagDirectory, "", "persistent Maven download cache directory")
	cmd.Flags().Int64Var(&o.scan.DependencyCache.MaxBytes, dependencycache.FlagMaxBytes, 0, "download cache capacity in bytes; zero selects 5 GiB")
	cmd.Flags().BoolVar(&o.scan.DependencyCache.Refresh, dependencycache.FlagRefresh, false, "refresh persistent Maven download cache")
	cmd.Flags().BoolVar(&o.scan.Maven.AuditPublicFallback, auditPublicFallbackFlag, false, auditPublicFallbackHelp)
	cmd.Flags().StringVar(&o.maven.MavenSettingPath, "maven-settings", "", "Maven settings path")
	cmd.Flags().StringVar(&o.maven.MavenVersion, "maven-version", "", "native Maven semantics: 3, 4, or a concrete version; overrides project Wrapper evidence")
	cmd.Flags().StringArrayVar(&o.maven.AdditionalPrependArgs, "maven-prepend-arg", nil, "prepend a Maven argument; repeatable")
	cmd.Flags().StringArrayVar(&o.maven.AdditionalArgs, "maven-arg", nil, "append a Maven argument; repeatable")
	cmd.Flags().BoolVar(&o.scan.SkipSkillScan, "skip-skills", false, "disable local Skills scanning")
	return cmd
}

func localContext(cmd *cobra.Command) (context.Context, error) {
	ctx := scanerr.WithCtx(ui.With(cmd.Context(), ui.None))
	return common.InitLogger(ctx)
}

func (o *sourceOptions) run(cmd *cobra.Command, args []string) (err error) {
	defer func() {
		if err != nil {
			exitcode.Set(sbomExitFailure)
		}
	}()
	ctx, err := localContext(cmd)
	if err != nil {
		return err
	}
	config := toolver.Get(ctx)
	if cmd.Flags().Changed("maven-command") {
		config.Maven.MavenCommand = o.maven.MavenCommand
	}
	if cmd.Flags().Changed("maven-version") {
		config.Maven.MavenVersion = o.maven.MavenVersion
	}
	if cmd.Flags().Changed("maven-settings") {
		config.Maven.MavenSettingPath = o.maven.MavenSettingPath
	}
	if cmd.Flags().Changed("maven-prepend-arg") {
		config.Maven.AdditionalPrependArgs = append([]string(nil), o.maven.AdditionalPrependArgs...)
	}
	if cmd.Flags().Changed("maven-arg") {
		config.Maven.AdditionalArgs = append([]string(nil), o.maven.AdditionalArgs...)
	}
	ctx = toolver.WithConfig(ctx, config)
	if o.mavenEnvironmentPath != "" {
		data, readErr := os.ReadFile(o.mavenEnvironmentPath)
		if readErr != nil {
			return readErr
		}
		var target inventory.MavenEnvironment
		if decodeErr := json.Unmarshal(data, &target); decodeErr != nil {
			return decodeErr
		}
		o.scan.Maven.Environment = &target
	}
	o.scan.Path = args[0]
	result, scanErr := sca.Scan(ctx, o.scan)
	if result == nil {
		return scanErr
	}
	if !o.output.format.IsInventory() {
		result = result.ForScope(sca.Scope{ExcludeDev: o.output.filters.excludeDevDeps, DirectOnly: o.output.filters.directOnlyDeps})
	}
	// Scan owns its diagnostic context; export that authoritative warning set.
	for _, warning := range result.Warnings {
		scanerr.Add(ctx, warning)
	}
	warnings := scanWarningDetails(ctx)
	var coverageWarnings []string
	for _, warning := range result.Warnings {
		if warning.Diagnostic().Incomplete() {
			coverageWarnings = append(coverageWarnings, warning.Content)
		}
	}
	code := sbomScanExitCode(result.Task, scanErr, coverageWarnings)
	exitcode.Set(code)
	reportSBOMScanOutcome(code, scanErr, warnings)
	return o.output.print(ctx, result)
}

// EnvCmd exports installed components; source build settings do not apply.
func EnvCmd() *cobra.Command {
	output := &outputOptions{}
	var processes, disablePatches bool
	var seconds int
	cmd := &cobra.Command{Use: "envscan", Short: "Export installed environment components as a local SBOM", Args: cobra.NoArgs}
	output.flags(cmd, stdoutOutput)
	cmd.Flags().BoolVar(&processes, "scan-process", false, "include running process components")
	cmd.Flags().BoolVar(&disablePatches, "disable-windows-patch-scan", false, "skip installed Windows patches")
	cmd.Flags().IntVar(&seconds, "windows-patch-scan-timeout", 60, "Windows patch scan timeout in seconds")
	cmd.RunE = func(cmd *cobra.Command, _ []string) (err error) {
		defer func() {
			if err != nil {
				exitcode.Set(sbomExitFailure)
			}
		}()
		ctx, err := localContext(cmd)
		if err != nil {
			return err
		}
		timeout := time.Duration(seconds) * time.Second
		if disablePatches || seconds < 1 {
			timeout = 0
		}
		task := &model.ScanTask{}
		ctx = model.WithScanTask(ctx, task)
		err = envinspection.InspectEnv(ctx, processes, timeout)
		warnings := scanWarningDetails(ctx)
		code := sbomScanExitCode(task, err, warnings)
		exitcode.Set(code)
		reportSBOMScanOutcome(code, err, warnings)
		return output.print(ctx, &sca.Result{Task: task, Modules: task.Modules, ProjectPath: task.ProjectPath, Warnings: scanerr.GetAll(ctx), Error: err})
	}
	return cmd
}
