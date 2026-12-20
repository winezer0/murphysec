package maven

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/winezer0/murphysec/v3/env"
	"github.com/winezer0/murphysec/v3/toolver"
)

const mavenVersionCommandFixture = `package main
import("fmt";"os";"time")
func main(){
 if len(os.Args)<2 || os.Args[1]!="--version" {panic("unexpected command")}
 switch os.Getenv("JAVA_HOME") {
 case "fail": os.Exit(7)
 case "wait": time.Sleep(30*time.Second)
 case "jdk-two": fmt.Println("Apache Maven 3.9.2"); return
 }
 fmt.Println("Apache Maven 3.9.1")
}`

func TestMavenDiscoveryUsesCurrentScanConfiguration(t *testing.T) {
	program := buildMavenCommandFixture(t, mavenVersionCommandFixture)
	previousNoMaven, previousNoBuild := env.DisableMvnCommand, env.DoNotBuild
	env.DisableMvnCommand, env.DoNotBuild = false, false
	t.Cleanup(func() { env.DisableMvnCommand, env.DoNotBuild = previousNoMaven, previousNoBuild })
	configFor := func(java string) *toolver.Config {
		return &toolver.Config{Maven: toolver.Maven{MavenCommand: program, JavaHome: java, MavenSettingPath: java + ".xml", AdditionalArgs: []string{"-P" + java}, AdditionalPrependArgs: []string{"-Dscan=" + java}}}
	}

	t.Run("sequential settings and Java", func(t *testing.T) {
		for _, java := range []string{"jdk-one", "jdk-two"} {
			config := configFor(java)
			info, err := CheckMvnCommand(toolver.WithConfig(context.Background(), config), false)
			wantVersion := "3.9.1"
			if java == "jdk-two" {
				wantVersion = "3.9.2"
			}
			if err != nil || info == nil {
				t.Fatalf("discover %s: %v", java, err)
			}
			want := []string{program, "-Dscan=" + java, "--settings", java + ".xml", "--batch-mode", "validate", "-P" + java}
			if info.JavaHome != java || info.MvnVersion != wantVersion || !reflect.DeepEqual(info.Command(context.Background(), "validate").Args, want) {
				t.Fatalf("another scan's command was reused: %+v", info)
			}
			config.Maven.AdditionalArgs[0] = "-Pmutated"
			config.Maven.AdditionalPrependArgs[0] = "-Dmutated=true"
			if !reflect.DeepEqual(info.Command(context.Background(), "validate").Args, want) {
				t.Fatal("returned arguments alias caller configuration")
			}
		}
	})
	t.Run("different executable", func(t *testing.T) {
		config := configFor("jdk-one")
		config.Maven.MavenCommand = filepath.Join(t.TempDir(), "missing-maven")
		if info, err := CheckMvnCommand(toolver.WithConfig(context.Background(), config), false); err == nil || info != nil {
			t.Fatalf("invalid current executable bypassed: %v %v", info, err)
		}
	})
	t.Run("failure is not cached", func(t *testing.T) {
		if _, err := CheckMvnCommand(toolver.WithConfig(context.Background(), configFor("fail")), false); err == nil {
			t.Fatal("failed probe accepted")
		}
		info, err := CheckMvnCommand(toolver.WithConfig(context.Background(), configFor("jdk-two")), false)
		if err != nil || info == nil || info.MvnVersion != "3.9.2" {
			t.Fatalf("earlier failure poisoned later scan: %v %v", info, err)
		}
	})
	t.Run("cancellation is not cached", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		_, err := CheckMvnCommand(toolver.WithConfig(ctx, configFor("wait")), false)
		if err == nil || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("probe cancellation failed: %v", err)
		}
		if info, err := CheckMvnCommand(toolver.WithConfig(context.Background(), configFor("jdk-one")), false); err != nil || info == nil {
			t.Fatalf("canceled probe poisoned later scan: %v %v", info, err)
		}
	})
	t.Run("parallel configurations", func(t *testing.T) {
		var wg sync.WaitGroup
		for _, java := range []string{"jdk-one", "jdk-two"} {
			wg.Add(1)
			go func(java string) {
				defer wg.Done()
				info, err := CheckMvnCommand(toolver.WithConfig(context.Background(), configFor(java)), false)
				if err != nil || info == nil || info.JavaHome != java || info.UserSettingsPath != java+".xml" {
					t.Errorf("parallel scan configuration leaked: %v %v", info, err)
				}
			}(java)
		}
		wg.Wait()
	})
	t.Run("off wins before discovery", func(t *testing.T) {
		config := configFor("wait")
		if _, err := CheckMvnCommand(toolver.WithConfig(context.Background(), config), true); !errors.Is(err, ErrMvnDisabled) {
			t.Fatalf("off policy bypassed: %v", err)
		}
	})
}
