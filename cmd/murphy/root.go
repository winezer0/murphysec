package murphy

import (
	"fmt"
	"github.com/spf13/cobra"
	"github.com/winezer0/murphysec/v3/cmd/murphy/internal/auth"
	"github.com/winezer0/murphysec/v3/cmd/murphy/internal/binscan"
	"github.com/winezer0/murphysec/v3/cmd/murphy/internal/common"
	"github.com/winezer0/murphysec/v3/cmd/murphy/internal/internalcmd"
	"github.com/winezer0/murphysec/v3/cmd/murphy/internal/scan"
	"github.com/winezer0/murphysec/v3/env"
	"github.com/winezer0/murphysec/v3/logger"
	"github.com/winezer0/murphysec/v3/module"
	"github.com/winezer0/murphysec/v3/utils/must"
	"github.com/winezer0/murphysec/v3/version"
	"os"
	"strings"
)

var versionFlag bool

func preRun(cmd *cobra.Command, args []string) error {
	if versionFlag {
		fmt.Println(version.FullInfo())
		fmt.Printf("Supported modules: %s\n", strings.Join(module.GetSupportedModuleList(), ", "))
		os.Exit(0)
	}

	logger.LogFileCleanup()

	return nil
}

func rootCmd() *cobra.Command {
	c := &cobra.Command{
		Use:               env.RootCommand,
		PersistentPreRunE: preRun,
		TraverseChildren:  true,
		Run: func(cmd *cobra.Command, args []string) {
			must.Must(cmd.Help())
		},
	}

	// version
	c.PersistentFlags().BoolVarP(&versionFlag, "version", "v", false, "show version and exit")

	// Logging
	c.PersistentFlags().BoolVar(&common.NoLogFile, "no-log-file", false, "do not write log file")
	c.PersistentFlags().StringVar(&common.LogFileOverride, "write-log-to", "", "specify log file path")
	c.PersistentFlags().Var(&common.LogLevel, "log-level", "specify log level, must be silent|error|warn|info|debug")
	c.PersistentFlags().BoolVar(&common.EnableNetworkLogging, "network-log", false, "print network data")
	_ = c.PersistentFlags().MarkHidden("network-log")

	// API: Authentication & Network
	c.PersistentFlags().StringVar(&common.CliTokenOverride, "token", "", "specify API token")
	c.PersistentFlags().StringVar(&common.CliTeamIdOverride, "team-id", "", "specify team id")
	c.PersistentFlags().StringVar(&common.CliServerAddressOverride, "server", "", "specify server address")
	c.PersistentFlags().BoolVarP(&env.CliTlsAllowInsecure, "allow-insecure", "x", false, "Allow insecure TLS connection")
	c.PersistentFlags().BoolVar(&env.NoWait, "no-wait", false, "do not wait scan result")
	c.PersistentFlags().StringVar(&env.StorageUploadSBom, "store-upload-sbom", "", "")

	c.AddCommand(auth.Cmd())
	c.AddCommand(scan.Cmd())
	c.AddCommand(scan.IdeaScan())
	c.AddCommand(scan.DfCmd())
	c.AddCommand(scan.SbomScan())
	c.AddCommand(scan.EnvCmd())
	c.AddCommand(binscan.Cmd())
	c.AddCommand(binscan.ImageScanCmd())
	c.AddCommand(internalcmd.Cmd())
	c.AddCommand(internalcmd.MachineIdCmd())
	return c
}

func Execute() error {
	return rootCmd().Execute()
}
