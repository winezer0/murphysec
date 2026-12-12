package scan

import (
	"fmt"
	"os"
	"strings"

	"github.com/winezer0/murphysec/v3/model"
)

const (
	sbomExitComplete = 0
	sbomExitPartial  = 1
	sbomExitFailure  = 2
	sbomExitEmpty    = 3
)

// sbomScanExitCode classifies inventory-only scans while preserving usable partial output.
func sbomScanExitCode(task *model.ScanTask, scanErr error, warnings []string) int {
	if task == nil {
		return sbomExitFailure
	}
	hasComponents := false
	for _, module := range task.Modules {
		if len(module.ComponentList()) > 0 {
			hasComponents = true
			break
		}
	}
	if scanErr != nil || len(warnings) > 0 {
		if hasComponents {
			return sbomExitPartial
		}
		return sbomExitFailure
	}
	if !hasComponents {
		return sbomExitEmpty
	}
	return sbomExitComplete
}

// reportSBOMScanOutcome prints the status associated with an inventory-only scan exit code.
func reportSBOMScanOutcome(code int, scanErr error, warnings []string) {
	if code == sbomExitComplete {
		return
	}
	if code == sbomExitEmpty {
		fmt.Fprintln(os.Stderr, "info: scan completed with no recognized dependency components; writing an empty SBOM")
		return
	}

	message := "dependency scan incomplete; writing partial SBOM"
	if code == sbomExitFailure {
		message = "dependency scan failed without a usable SBOM"
	}
	if scanErr != nil {
		fmt.Fprintf(os.Stderr, "warning: %s: %v\n", message, scanErr)
		return
	}
	if detail := strings.Join(warnings, "; "); detail != "" {
		fmt.Fprintf(os.Stderr, "warning: %s: %s\n", message, detail)
		return
	}
	fmt.Fprintf(os.Stderr, "warning: %s\n", message)
}
