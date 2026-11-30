package cv

import (
	"context"
	"github.com/winezer0/murphysec/v3/infra/ui"
	"github.com/winezer0/murphysec/v3/model"
	"testing"
)

func TestDisplayScanResultSummary(t *testing.T) {
	var ctx = ui.With(context.TODO(), ui.CLI)
	DisplayScanResultSummary(ctx, 10, 5, 3, []model.ScanWarning{{Kind: "test_foo"}, {Kind: "bar"}})
}
