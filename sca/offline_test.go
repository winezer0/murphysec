package sca

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/winezer0/murphysec/v4/model"
	"github.com/winezer0/murphysec/v4/toolver"
	"github.com/winezer0/processkit/proxy"
)

func TestScanOfflineRetainsDeclaredFactsWithoutRequests(t *testing.T) {
	for _, tc := range []struct {
		name            string
		offline, custom bool
	}{
		{name: "online"}, {name: "offline", offline: true},
		{name: "task proxy", custom: true}, {name: "offline task proxy", offline: true, custom: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			offline := tc.offline
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				artifact, children := "library", `<dependencies><dependency><groupId>fixture</groupId><artifactId>leaf</artifactId><version>1</version></dependency></dependencies>`
				if strings.Contains(r.URL.Path, "/leaf/") {
					artifact, children = "leaf", ""
				}
				io.WriteString(w, `<project><groupId>fixture</groupId><artifactId>`+artifact+`</artifactId><version>1</version>`+children+`</project>`)
			}))
			defer server.Close()
			endpoint := server.URL
			var taskProxy *proxy.Policy
			if tc.custom {
				endpoint = "http://metadata.invalid"
				taskProxy = &proxy.Policy{Mode: proxy.ModeCustom, URL: server.URL}
			}
			root, base := t.TempDir(), t.TempDir()
			settings := filepath.Join(base, "settings.xml")
			files := map[string]string{
				filepath.Join(root, "pom.xml"): `<project><modelVersion>4.0.0</modelVersion><groupId>fixture</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency><groupId>fixture</groupId><artifactId>library</artifactId><version>1</version></dependency></dependencies></project>`,
				settings:                       `<settings><localRepository>` + filepath.ToSlash(filepath.Join(base, "repository")) + `</localRepository><mirrors><mirror><id>fixture</id><mirrorOf>*</mirrorOf><url>` + endpoint + `</url></mirror></mirrors></settings>`,
			}
			for path, text := range files {
				if err := os.WriteFile(path, []byte(text), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx := toolver.WithConfig(context.Background(), &toolver.Config{Maven: toolver.Maven{MavenSettingPath: settings, MavenVersion: "3", MavenCommand: filepath.Join(base, "maven", "bin", "mvn")}})
			result, err := Scan(ctx, Options{Path: root, Offline: offline, Build: model.BuildOff, SkipSkillScan: true, Proxy: taskProxy})
			if err != nil || result == nil {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			if result.Task.Offline != offline {
				t.Fatal("task lost policy")
			}
			data, err := result.MarshalSPDX()
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(data), "pkg:maven/fixture/library@1") {
				t.Fatalf("declaration lost: %s", data)
			}
			if strings.Contains(string(data), "pkg:maven/fixture/leaf@1") == offline {
				t.Fatalf("unexpected transitive facts: %s", data)
			}
			if (requests.Load() == 0) != offline {
				t.Fatalf("offline=%t requests=%d", offline, requests.Load())
			}
		})
	}
}
