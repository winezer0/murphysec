package shared

import "github.com/winezer0/murphysec/v3/model"

// DiagnosticSnapshotMissing identifies an unavailable locked dependency subgraph.
const DiagnosticSnapshotMissing = "pnpm_snapshot_missing"

type DepTree struct {
	Name         string
	Dependencies []model.DependencyItem
}
