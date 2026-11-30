package internalcmd

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/winezer0/murphysec/v3/version"
)

func MachineIdCmd() *cobra.Command {
	return &cobra.Command{
		Use: "machine-id",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Println(version.MachineId())
		},
		Hidden: true,
	}
}
