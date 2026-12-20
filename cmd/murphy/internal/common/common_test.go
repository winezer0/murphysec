package common

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/winezer0/murphysec/v3/infra/logctx"
)

func TestDisabledLogFileAllowsRepeatedCommands(t *testing.T) {
	path := filepath.Join(t.TempDir(), "disabled.log")
	options := DefaultLogOptions()
	options.NoFile = true
	options.File = path
	for i := 0; i < 2; i++ {
		ctx, err := InitLogger(WithLogOptions(context.Background(), options))
		if err != nil {
			t.Fatal(err)
		}
		logctx.Use(ctx).Info("local command")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("disabled log file exists: %v", err)
	}
}

func TestSBOMFormatValidation(t *testing.T) {
	for _, value := range []string{SBOMFormatSPDX, "spdx", SBOMFormatMSDX} {
		var flag SBOMFormatFlag
		if err := flag.Set(value); err != nil {
			t.Fatal(err)
		}
		if flag.IsSPDX() != (value != SBOMFormatMSDX) {
			t.Fatalf("format=%s", flag.String())
		}
	}
	for _, value := range []string{"", "invalid"} {
		var flag SBOMFormatFlag
		if err := flag.Set(value); err == nil {
			t.Fatalf("invalid format accepted: %q", value)
		}
	}
}
