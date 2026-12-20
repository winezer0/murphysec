package scan

import (
	"github.com/spf13/cobra"
	"github.com/winezer0/murphysec/v3/cmd/murphy/internal/common"
)

// SbomScan is the dedicated "generate an SBOM" command.
//
// It is a thin alias for `dfscan --sbom-format spdx-json`. The work is done by
// the same code path, so the two spellings cannot drift apart. Delegating also
// means sbom inherits what it used to lack: the output filters and the
// document annotations that record a degraded scan or packages no consumer can
// identify.
func SbomScan() *cobra.Command {
	var out string
	cmd := &cobra.Command{
		Use:   "sbom <DIR>",
		Short: "Scan project dependencies and write an SPDX-JSON SBOM (alias for dfscan --sbom-format spdx-json)",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			if out == "" {
				out = "spdx.json"
			}
			sbomOutputConfig = out
			sbomOutputType = common.SBOMFormatFlag{Valid: true, Format: common.SBOMFormatSPDX}
			dfScanRun(cmd, args)
		},
	}
	cmd.Flags().StringVar(&out, "out", "", "output file path, use \"-\" to output to stdout (default spdx.json)")
	cmd.Flags().Var(&buildMode, "build", "external tools: off, auto (default), or on; independent of metadata networking")
	cmd.Flags().BoolVar(&excludeDevDeps, "exclude-dev", false, "omit dev/test/provided dependencies from the SBOM")
	cmd.Flags().BoolVar(&directOnlyDeps, "direct-only", false, "omit transitive dependencies from the SBOM")
	return cmd
}
