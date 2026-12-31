package inspector

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDirScannerRecordsReadFailureWithoutStoppingSiblings(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"blocked", "healthy"} {
		if err := os.Mkdir(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	scanner := &dirScanner{root: root, readDir: func(path string) ([]os.DirEntry, error) {
		if filepath.Base(path) == "blocked" {
			return nil, errors.New("injected read failure")
		}
		return os.ReadDir(path)
	}}
	scanner.scan(context.Background())
	if scanner.readFailure.count != 1 || scanner.readFailure.first != "blocked" || scanner.depthLimit.count != 0 {
		t.Fatalf("unexpected discovery boundary: %+v %+v", scanner.readFailure, scanner.depthLimit)
	}
}
