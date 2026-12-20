package scan

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/winezer0/murphysec/v3/model"
)

func TestBuildCLIContract(t *testing.T) {
	previous := buildMode
	t.Cleanup(func() { buildMode = previous })
	for _, factory := range []struct {
		name    string
		command func() *cobra.Command
	}{
		{"scan", Cmd}, {"dfscan", DfCmd}, {"sbom", SbomScan},
	} {
		t.Run(factory.name, func(t *testing.T) {
			for _, value := range []string{"off", "auto", "on"} {
				buildMode = model.BuildAuto
				command := factory.command()
				if command.Flags().Lookup("no-build") != nil {
					t.Fatal("obsolete flag retained")
				}
				if err := command.ParseFlags([]string{"--build=" + value}); err != nil {
					t.Fatal(err)
				}
				if buildMode.String() != value {
					t.Fatal(buildMode)
				}
			}
			buildMode = model.BuildAuto
			command := factory.command()
			if err := command.ParseFlags(nil); err != nil || buildMode != model.BuildAuto {
				t.Fatalf("default=%s err=%v", buildMode, err)
			}
			if err := command.ParseFlags([]string{"--build=invalid"}); err == nil {
				t.Fatal("invalid mode accepted")
			}
		})
	}
}
