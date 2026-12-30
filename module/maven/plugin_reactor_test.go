package maven

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/winezer0/murphysec/v3/scanerr"
)

const graphCommandFixture = `package main
import("encoding/json";"fmt";"os";"path/filepath";"strings")
func main(){
 args,_:=json.Marshal(os.Args[1:]); if err:=os.WriteFile("fixture-args.json",args,0600);err!=nil {panic(err)}
 name:="dependency-graph.json"
 for _,arg:=range os.Args[1:] {if strings.HasPrefix(arg,"-DoutputFileName="){name=strings.TrimPrefix(arg,"-DoutputFileName=")}}
 mode,_:=os.ReadFile("fixture-mode")
 if string(mode)=="none" {return}
 for _,module:=range []string{"root","regular"} {
  dir:="target"; if module!="root" {dir=filepath.Join(module,dir)}
  if err:=os.MkdirAll(dir,0700);err!=nil {panic(err)}
  graph:=fmt.Sprintf(` + "`" + `{"artifacts":[{"groupId":"fixture","artifactId":%q,"version":"1","types":["pom"]},{"groupId":"fixture","artifactId":"leaf","version":"1","types":["jar"],"scopes":["compile"]}],"dependencies":[{"numericFrom":0,"numericTo":1}]}` + "`" + `,module)
  if string(mode)=="bad-module" && module=="regular" {graph="invalid-json"}
  if string(mode)=="ambiguous" {graph=strings.Replace(graph,"\"types\":[\"jar\"]","\"types\":[\"jar\"],\"classifiers\":[\"first\",\"second\"]",1)}
  if err:=os.WriteFile(filepath.Join(dir,name),[]byte(graph),0600);err!=nil {panic(err)}
  if string(mode)=="fail" {os.Exit(7)}
  if string(mode)=="detail-fail" && strings.Contains(strings.Join(os.Args," "),"-DshowDuplicates=true") {os.Exit(7)}
 }
}`

func buildMavenCommandFixture(t *testing.T, source string) string {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "main.go")
	if err := os.WriteFile(file, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(dir, "maven-fixture")
	if runtime.GOOS == "windows" {
		program += ".exe"
	}
	command := exec.Command("go", "build", "-o", program, file)
	command.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED=0")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("compile command fixture: %v\n%s", err, output)
	}
	return program
}

func TestMavenPluginUsesNativeSelectionAndCurrentRunGraphs(t *testing.T) {
	program := buildMavenCommandFixture(t, graphCommandFixture)
	for _, mode := range []string{"success", "none", "fail", "bad-module", "detail-fail"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			body := `<modules><module>regular</module></modules><profiles><profile><id>inactive</id><modules><module>inactive</module></modules></profile></profiles>`
			writeProfilePom(t, filepath.Join(root, "pom.xml"), `<project>`+fixturePom("root", "1", body)+`</project>`)
			for _, module := range []string{"regular", "inactive"} {
				writeProfilePom(t, filepath.Join(root, module, "pom.xml"), `<project>`+fixturePom(module, "1", "")+`</project>`)
			}
			stale := filepath.Join(root, "inactive", "target", "dependency-graph.json")
			writeProfilePom(t, stale, `{"artifacts":[{"groupId":"fixture","artifactId":"stale","version":"1","types":["pom"]}]}`)
			before, err := os.ReadFile(stale)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "fixture-mode"), []byte(mode), 0600); err != nil {
				t.Fatal(err)
			}
			ctx := scanerr.WithCtx(context.Background())
			deps, err := ScanDepsByPluginCommand(ctx, root, &MvnCommandInfo{Path: program, AdditionalArgs: []string{"-Pselected,!inactive"}})
			if mode != "success" {
				if err == nil {
					t.Fatal("failed/empty invocation reused stale dependency data")
				}
				if mode != "none" && (deps == nil || len(deps.ListAllEntries()) == 0 || len(scanerr.GetAll(ctx)) == 0) {
					t.Fatal("partial invocation lost successful modules or coverage diagnostics")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				var modules []string
				for _, entry := range deps.ListAllEntries() {
					modules = append(modules, entry.coordinate.ArtifactId)
				}
				if want := []string{"regular", "root"}; !reflect.DeepEqual(modules, want) {
					t.Fatalf("current reactor=%v want=%v", modules, want)
				}
			}
			data, err := os.ReadFile(filepath.Join(root, "fixture-args.json"))
			if err != nil {
				t.Fatal(err)
			}
			var args, profileArgs []string
			if err := json.Unmarshal(data, &args); err != nil {
				t.Fatal(err)
			}
			for _, arg := range args {
				if strings.HasPrefix(arg, "-P") {
					profileArgs = append(profileArgs, arg)
				}
			}
			if want := []string{"-Pselected,!inactive"}; !reflect.DeepEqual(profileArgs, want) {
				t.Fatalf("scanner injected profile activation: %v", profileArgs)
			}
			if after, err := os.ReadFile(stale); err != nil || string(after) != string(before) {
				t.Fatal("pre-existing graph was modified")
			}
			if err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
				if err == nil && !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") && entry.Name() != "fixture-args.json" && path != stale {
					t.Errorf("invocation graph not cleaned: %s", path)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
