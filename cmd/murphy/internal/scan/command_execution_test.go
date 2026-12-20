package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/winezer0/murphysec/v3/cmd/murphy/internal/common"
	"github.com/winezer0/murphysec/v3/infra/exitcode"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/sca"
)

func TestSourceCommandFormatsAndRepeatedExecution(t *testing.T) {
	t.Cleanup(func() { exitcode.Set(0) })
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.org/fixture\n\ngo 1.24\nrequire example.org/runtime v1.2.3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	sdk, err := sca.Scan(context.Background(), sca.Options{Path: root, Build: model.BuildOff})
	if err != nil {
		t.Fatal(err)
	}
	sdkData, err := sdk.MarshalSPDX()
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{common.SBOMFormatMSDX, common.SBOMFormatSPDX} {
		t.Run(format, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "result.json")
			cmd := SbomScan()
			logging := common.DefaultLogOptions()
			logging.NoFile = true
			cmd.SetContext(common.WithLogOptions(context.Background(), logging))
			cmd.SetArgs([]string{root, "--build=off", "--format=" + format, "--out=" + path})
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !json.Valid(data) {
				t.Fatal("invalid JSON")
			}
			if format == common.SBOMFormatSPDX {
				for _, doc := range [][]byte{data, sdkData} {
					if !strings.Contains(string(doc), "pkg:golang/example.org/runtime@v1.2.3") {
						t.Fatalf("CLI/SDK dependency missing: %s", doc)
					}
				}
			} else if !strings.Contains(string(data), "example.org/runtime") {
				t.Fatalf("missing dependency: %s", data)
			}
			if exitcode.Get() != sbomExitComplete {
				t.Fatalf("exit=%d", exitcode.Get())
			}
		})
	}
}

func TestSourceCommandOutputFailureAndCancellation(t *testing.T) {
	t.Cleanup(func() { exitcode.Set(0) })
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.org/fixture\n\ngo 1.24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := SbomScan()
	logging := common.DefaultLogOptions()
	logging.NoFile = true
	cmd.SetContext(common.WithLogOptions(context.Background(), logging))
	cmd.SetArgs([]string{root, "--build=off", "--out=" + root})
	if err := cmd.Execute(); err == nil {
		t.Fatal("output directory accepted")
	}
	if exitcode.Get() != sbomExitFailure {
		t.Fatalf("exit=%d", exitcode.Get())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := sca.Scan(ctx, sca.Options{Path: root, Build: model.BuildOff})
	if err == nil && (result == nil || len(result.Warnings) == 0) {
		t.Fatal("cancellation lost")
	}
}
