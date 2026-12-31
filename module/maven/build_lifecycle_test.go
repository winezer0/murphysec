package maven

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/winezer0/murphysec/v4/env"
)

// The native stand-in spawns its own child and records late filesystem writes.
// A canceled command must stop both processes, not just return an error or PID.
const mavenLifecycleFixture = `package main
import("encoding/json";"fmt";"os";"os/exec";"path/filepath";"time")
func write(name string, data []byte) {if err:=os.WriteFile(name,data,0600);err!=nil{panic(err)}}
func main(){
 root:=os.Getenv("MAVEN_LIFECYCLE_ROOT")
 if len(os.Args)>1 && os.Args[1]=="child" {
  write(filepath.Join(root,"child-ready"),[]byte("ready"))
  time.Sleep(2*time.Second);write(filepath.Join(root,"child.late"),[]byte("survived"));return
 }
 cwd,err:=os.Getwd();if err!=nil{panic(err)}
 data,err:=json.Marshal(map[string]any{"directory":cwd,"args":os.Args[1:],"java_home":os.Getenv("JAVA_HOME")});if err!=nil{panic(err)}
 write(filepath.Join(root,"invocation.json"),data)
 if os.Getenv("MAVEN_LIFECYCLE_MODE")=="failure" {fmt.Fprintln(os.Stderr,"[ERROR] controlled failure");os.Exit(7)}
 if os.Getenv("MAVEN_LIFECYCLE_MODE")=="success" {fmt.Println("[INFO] success");return}
 command:=exec.Command(os.Args[0],"child");command.Stdout=os.Stdout;command.Stderr=os.Stderr
 if err:=command.Start();err!=nil{panic(err)}
 for {if _,err:=os.Stat(filepath.Join(root,"child-ready"));err==nil{break};time.Sleep(time.Millisecond)}
 fmt.Println("[INFO] Maven started")
 write(filepath.Join(root,"ready"),[]byte("ready"))
 time.Sleep(2*time.Second);write(filepath.Join(root,"parent.late"),[]byte("survived"))
 if err:=command.Wait();err!=nil{panic(err)}
}`

func TestMavenBuildLifecycle(t *testing.T) {
	program := buildMavenCommandFixture(t, mavenLifecycleFixture)
	for _, mode := range []string{"success", "failure", "cancel", "deadline", "idle"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("MAVEN_LIFECYCLE_ROOT", root)
			t.Setenv("MAVEN_LIFECYCLE_MODE", mode)
			previous := env.CommandTimeout
			t.Cleanup(func() { env.CommandTimeout = previous })
			env.CommandTimeout = 5 * time.Second
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "idle" {
				env.CommandTimeout = 200 * time.Millisecond
			}
			if mode == "deadline" {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, time.Second)
				defer stop()
			}
			command := &PluginGraphCmd{ScanDir: root, MavenCmdInfo: &MvnCommandInfo{
				Path: program, JavaHome: "fixture-java-home", AdditionalArgs: []string{"-Pselected"},
			}}
			finished := make(chan error, 1)
			go func() { finished <- command.RunC(ctx) }()
			if mode == "cancel" || mode == "deadline" || mode == "idle" {
				waitForMavenMarker(t, filepath.Join(root, "ready"))
			}
			if mode == "cancel" {
				cancel()
			}
			var err error
			select {
			case err = <-finished:
			case <-time.After(10 * time.Second):
				t.Fatal("Maven process cleanup did not finish")
			}
			switch mode {
			case "success":
				if err != nil || command.TimeoutKilled {
					t.Fatalf("success: timeout=%v err=%v", command.TimeoutKilled, err)
				}
			case "failure":
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 7 || !strings.Contains(command.ErrText, "[ERROR] controlled failure") {
					t.Fatalf("lost native failure: err=%v text=%q", err, command.ErrText)
				}
			case "cancel":
				if !errors.Is(err, context.Canceled) || command.TimeoutKilled {
					t.Fatalf("cancel: timeout=%v err=%v", command.TimeoutKilled, err)
				}
			default:
				if !errors.Is(err, context.DeadlineExceeded) || !command.TimeoutKilled {
					t.Fatalf("timeout: timeout=%v err=%v", command.TimeoutKilled, err)
				}
			}
			var invocation struct {
				Directory string   `json:"directory"`
				Args      []string `json:"args"`
				JavaHome  string   `json:"java_home"`
			}
			data, readErr := os.ReadFile(filepath.Join(root, "invocation.json"))
			if readErr != nil || json.Unmarshal(data, &invocation) != nil || invocation.Directory != root || invocation.JavaHome != "fixture-java-home" || !strings.Contains(strings.Join(invocation.Args, " "), "-Pselected") {
				t.Fatalf("native invocation changed: %s %v", data, readErr)
			}
			if mode != "success" && mode != "failure" {
				assertMavenStoppedWriting(t, root)
			}
		})
	}
}

func waitForMavenMarker(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("native process did not create %s", filepath.Base(path))
}

func assertMavenStoppedWriting(t *testing.T, root string) {
	t.Helper()
	time.Sleep(2200 * time.Millisecond)
	for _, name := range []string{"parent.late", "child.late"} {
		if _, err := os.Stat(filepath.Join(root, name)); !os.IsNotExist(err) {
			t.Errorf("build process survived cleanup: %s %v", name, err)
		}
	}
}

// TestMavenOwnerExit verifies guardian cleanup when the hosting CLI cannot run defers.
func TestMavenOwnerExit(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native Linux parent-death regression")
	}
	program := buildMavenCommandFixture(t, mavenLifecycleFixture)
	root := t.TempDir()
	command := exec.Command(os.Args[0], "-test.run=^TestMavenOwnerExitHelper$")
	command.Env = append(os.Environ(), "MAVEN_OWNER_HELPER="+program, "MAVEN_LIFECYCLE_ROOT="+root)
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	})
	waitForMavenMarker(t, filepath.Join(root, "ready"))
	if err := command.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := command.Wait(); err == nil {
		t.Fatal("helper was not terminated")
	}
	assertMavenStoppedWriting(t, root)
}

func TestMavenOwnerExitHelper(t *testing.T) {
	program := os.Getenv("MAVEN_OWNER_HELPER")
	if program == "" {
		t.Skip("subprocess helper")
	}
	command := PluginGraphCmd{ScanDir: os.Getenv("MAVEN_LIFECYCLE_ROOT"), MavenCmdInfo: &MvnCommandInfo{Path: program}}
	if err := command.RunC(context.Background()); err != nil {
		t.Fatal(err)
	}
}
