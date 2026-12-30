package maven

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/toolver"
	"github.com/winezer0/processkit/processrunner"
)

const mavenProbeFixture = `package main
import("fmt";"os";"strings";"time")
func main(){
 switch os.Getenv("JAVA_HOME") {
 case "fail": fmt.Fprintln(os.Stderr,"private-output");os.Exit(7)
 case "wait": time.Sleep(30*time.Second)
 case "overflow": fmt.Println("Apache Maven 3.9.9");fmt.Print(strings.Repeat("a",128<<10))
 case "invalid": fmt.Println("not Maven")
 default: fmt.Println("Apache Maven 3.9.9")
 }
}`

func TestMavenVersionProbeBoundaries(t *testing.T) {
	program := buildMavenCommandFixture(t, mavenProbeFixture)
	for _, mode := range []string{"success", "fail", "wait", "overflow", "invalid"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if mode == "wait" {
				ctx, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
				defer cancel()
			}
			version, err := checkMvnVersion(ctx, program, mode)
			switch mode {
			case "success":
				if err != nil || version != "3.9.9" {
					t.Fatalf("version=%q error=%v", version, err)
				}
			case "fail":
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 7 {
					t.Fatalf("exit cause lost: %v", err)
				}
			case "wait":
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("deadline cause lost: %v", err)
				}
			case "overflow":
				if !errors.Is(err, processrunner.ErrOutputLimit) || version != "" {
					t.Fatalf("truncated probe accepted: %q %v", version, err)
				}
			case "invalid":
				if !errors.Is(err, ErrCheckMvnVersion) {
					t.Fatalf("invalid version accepted: %q %v", version, err)
				}
			}
		})
	}
	t.Run("probe deadline retains an active scan", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(scanerr.WithCtx(context.Background()), 12*time.Second)
		defer cancel()
		_, err := checkMvnVersion(ctx, program, "wait")
		if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			t.Fatalf("probe and scan deadlines confused: probe=%v scan=%v", err, ctx.Err())
		}
		recordMavenProbeFailure(ctx, err)
		warnings := scanerr.GetAll(ctx)
		if len(warnings) != 1 || warnings[0].Kind != scanerr.KindMavenTimeout {
			t.Fatalf("probe timeout reason lost: %+v", warnings)
		}
	})
}

func TestMavenProbeCancellationOwnsChildProcesses(t *testing.T) {
	program := buildMavenCommandFixture(t, mavenLifecycleFixture)
	root := t.TempDir()
	t.Setenv("MAVEN_LIFECYCLE_ROOT", root)
	t.Setenv("MAVEN_LIFECYCLE_MODE", "cancel")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	go func() { _, err := executeMvnVersion(ctx, program, "fixture-jdk"); finished <- err }()
	waitForMavenMarker(t, filepath.Join(root, "ready"))
	cancel()
	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation cause lost: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("version probe cleanup did not finish")
	}
	assertMavenStoppedWriting(t, root)
}

func TestMavenProbeExecutablePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix executable permissions")
	}
	program := buildMavenCommandFixture(t, mavenProbeFixture)
	for _, mode := range []string{"success", "fail"} {
		t.Run(mode, func(t *testing.T) {
			if err := os.Chmod(program, 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			version, err := checkMvnVersion(ctx, program, mode)
			if mode == "success" && (err != nil || version != "3.9.9") {
				t.Fatalf("permission recovery: version=%q error=%v", version, err)
			}
			if mode == "fail" {
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 7 {
					t.Fatalf("exit cause after permission recovery: %v", err)
				}
			}
			info, statErr := os.Stat(program)
			if statErr != nil {
				t.Fatal(statErr)
			}
			if info.Mode().Perm() != 0700 {
				t.Fatalf("permission recovery changed unrelated bits: %o", info.Mode().Perm())
			}
		})
	}
}

func TestMavenProbeFallbackReason(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		kind string
	}{
		{"missing", ErrMvnNotFound, scanerr.KindMavenNotFound},
		{"timeout", ErrCheckMvnVersion.Wrap(context.DeadlineExceeded), scanerr.KindMavenTimeout},
		{"invalid", ErrCheckMvnVersion, scanerr.KindMavenFailed},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := scanerr.WithCtx(context.Background())
			recordMavenProbeFailure(ctx, test.err)
			warnings := scanerr.GetAll(ctx)
			if len(warnings) != 1 || warnings[0].Kind != test.kind || !warnings[0].Diagnostic().Incomplete() {
				t.Fatalf("fallback reason lost: %+v", warnings)
			}
		})
	}
	t.Run("canceled scan has no fallback", func(t *testing.T) {
		ctx, cancel := context.WithCancel(scanerr.WithCtx(context.Background()))
		cancel()
		recordMavenProbeFailure(ctx, context.Canceled)
		if warnings := scanerr.GetAll(ctx); len(warnings) != 0 {
			t.Fatalf("canceled scan reported fallback: %+v", warnings)
		}
	})
}

// TestMavenProbeRealTools measures first/repeated and concurrent JVM startup;
// it does not change host caches or relax the production probe deadline.
func TestMavenProbeRealTools(t *testing.T) {
	command := os.Getenv("MURPHY_NATIVE_MAVEN")
	if command == "" {
		t.Skip("set explicit reviewed Maven and JDK paths")
	}
	config := &toolver.Config{Maven: toolver.Maven{MavenCommand: command, JavaHome: os.Getenv("MURPHY_NATIVE_JAVA_HOME")}}
	probe := func(t *testing.T) {
		ctx, cancel := context.WithTimeout(toolver.WithConfig(context.Background(), config), 12*time.Second)
		defer cancel()
		started := time.Now()
		info, err := CheckMvnCommand(ctx, false)
		if err != nil || info == nil {
			t.Fatalf("native version probe: %v", err)
		}
		t.Logf("version=%s elapsed=%s", info.MvnVersion, time.Since(started))
	}
	for _, name := range []string{"first", "repeat-one", "repeat-two"} {
		t.Run(name, probe)
	}
	t.Run("concurrent", func(t *testing.T) {
		for _, name := range []string{"one", "two"} {
			t.Run(name, func(t *testing.T) { t.Parallel(); probe(t) })
		}
	})
}
