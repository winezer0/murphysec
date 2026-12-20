package murphy

import (
	"fmt"
	"github.com/spf13/cobra"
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
		Args:              cobra.NoArgs,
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
	c.AddCommand(scan.DfCmd())
	c.AddCommand(scan.SbomScan())
	c.AddCommand(scan.EnvCmd())
	c.AddCommand(internalcmd.Cmd())
	c.AddCommand(internalcmd.MachineIdCmd())
	return c
}

func Execute() error {
	return rootCmd().Execute()
}
