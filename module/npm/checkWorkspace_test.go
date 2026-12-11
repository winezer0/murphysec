package npm

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
)

func TestSkipWorkspaceDirectoryKeepsMonorepoRoot(t *testing.T) {
	manifests := []struct {
		name string
		data string
	}{
		{name: "array", data: `{"workspaces":["packages/*"]}`},
		{name: "object", data: `{"workspaces":{"packages":["packages/*"],"nohoist":["**/react-native"]}}`},
	}
	for _, manifest := range manifests {
		t.Run(manifest.name, func(t *testing.T) {
			root := t.TempDir()
			member := filepath.Join(root, "packages", "app")
			if err := os.MkdirAll(member, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "package.json"), []byte(manifest.data), 0o600); err != nil {
				t.Fatal(err)
			}
			lockfile := `{"name":"mono","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"mono","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}},"node_modules/left-pad":{"version":"1.3.0"}}}`
			if err := os.WriteFile(filepath.Join(root, LockFileName), []byte(lockfile), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(member, "package.json"), []byte(`{"name":"app"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx := context.WithValue(context.Background(), model.BasePathKey, root)
			scanTask := &model.ScanTask{ProjectPath: root}
			ctx = model.WithInspectionTask(ctx, scanTask.BuildInspectionTask(root))
			modules, err := ScanNpmProject(ctx)
			if err != nil {
				t.Fatalf("scan monorepo root: %v", err)
			}
			if len(modules) != 1 || len(modules[0].Dependencies) != 1 || modules[0].Dependencies[0].CompName != "left-pad" {
				t.Fatalf("unexpected root scan result: %#v", modules)
			}
			if !skipWorkspaceDirectory(ctx, root) {
				t.Fatal("monorepo root was classified as its own workspace member")
			}
			if skipWorkspaceDirectory(ctx, member) {
				t.Fatal("workspace member was not recognized")
			}
		})
	}
}
