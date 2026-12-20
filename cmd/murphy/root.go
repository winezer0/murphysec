package murphy

import (
	"fmt"
	"github.com/spf13/cobra"
	"github.com/winezer0/murphysec/v3/cmd/murphy/internal/common"
	"github.com/winezer0/murphysec/v3/cmd/murphy/internal/scan"
	"github.com/winezer0/murphysec/v3/env"
	"github.com/winezer0/murphysec/v3/logger"
	"github.com/winezer0/murphysec/v3/module"
	"github.com/winezer0/murphysec/v3/utils/must"
	"github.com/winezer0/murphysec/v3/version"
	"os"
	"strings"
)

func rootCmd() *cobra.Command {
	var versionFlag bool
	logging := common.DefaultLogOptions()
	c := &cobra.Command{
		Use:  env.RootCommand,
		Args: cobra.NoArgs,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			if versionFlag {
				fmt.Println(version.FullInfo())
				fmt.Printf("Supported modules: %s\n", strings.Join(module.GetSupportedModuleList(), ", "))
				os.Exit(0)
			}
			logger.LogFileCleanup()
			cmd.SetContext(common.WithLogOptions(cmd.Context(), logging))
			return nil
		},
		TraverseChildren: true,
		Run: func(cmd *cobra.Command, args []string) {
			must.Must(cmd.Help())
		},
	}

	// version
	c.PersistentFlags().BoolVarP(&versionFlag, "version", "v", false, "show version and exit")

	// Logging
	c.PersistentFlags().BoolVar(&logging.NoFile, "no-log-file", false, "do not write log file")
	c.PersistentFlags().StringVar(&logging.File, "write-log-to", "", "specify log file path")
	c.PersistentFlags().Var(&logging.Level, "log-level", "specify log level, must be silent|error|warn|info|debug")
	c.AddCommand(scan.SbomScan())
	c.AddCommand(scan.EnvCmd())
	return c
}

func Execute() error {
	return rootCmd().Execute()
}
