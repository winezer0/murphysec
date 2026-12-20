package model

import (
	"context"
	"testing"

	"github.com/winezer0/murphysec/v3/env"
	"github.com/winezer0/murphysec/v3/scanerr"
)

func TestBuildModes(t *testing.T) {
	for _, tc := range []struct {
		value string
		valid bool
	}{
		{"off", true}, {"auto", true}, {"on", true}, {"", false}, {"true", false}, {"invalid", false},
	} {
		t.Run(tc.value, func(t *testing.T) {
			mode := BuildOff
			err := mode.Set(tc.value)
			if (err == nil) != tc.valid {
				t.Fatalf("Set(%q)=%v", tc.value, err)
			}
			if !tc.valid && mode != BuildOff {
				t.Fatal("invalid mode changed policy")
			}
		})
	}
	if (BuildMode("")).String() != "auto" {
		t.Fatal("zero mode is not auto")
	}
}

func TestBuildPolicyAndRequiredFailure(t *testing.T) {
	previous := env.DoNotBuild
	t.Cleanup(func() { env.DoNotBuild = previous })
	for _, mode := range []BuildMode{BuildOff, BuildAuto, BuildOn} {
		for _, disabled := range []bool{false, true} {
			t.Run(mode.String()+"/"+map[bool]string{true: "restricted", false: "allowed"}[disabled], func(t *testing.T) {
				env.DoNotBuild = disabled
				task := (&ScanTask{Build: mode}).BuildInspectionTask(t.TempDir())
				if task.IsNoBuild() != (disabled || mode == BuildOff) {
					t.Fatal("build permission mismatch")
				}
				ctx := scanerr.WithCtx(context.Background())
				registration := task.RegisterAutoBuild(ctx)
				registration.MarkFailed()
				registration.MarkFailed()
				want := 0
				if mode == BuildOn {
					want = 1
				}
				if got := scanerr.GetAll(ctx); len(got) != want {
					t.Fatalf("warnings=%v", got)
				}
			})
		}
	}
}
