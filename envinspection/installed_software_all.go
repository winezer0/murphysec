//go:build !windows

package envinspection

import (
	"context"
	"time"

	"github.com/winezer0/murphysec/v3/model"
)

func listInstalledSoftwareWindows(ctx context.Context) ([]model.DependencyItem, error) {
	return nil, nil
}
func listPendingPatch(ctx context.Context, windowsPatchScanTimeout time.Duration) []string {
	return nil
}
func getWindowsVersion() model.Component {
	return model.Component{}
}
