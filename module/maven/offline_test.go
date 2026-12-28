package maven

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/winezer0/murphysec/v3/infra/networkpolicy"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/toolver"
	"github.com/winezer0/scago/dependencycache"
)

func TestOfflinePOMAndCatalogUseOnlyCachedMetadata(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if filepath.Base(r.URL.Path) == "maven-metadata.xml" {
			io.WriteString(w, `<metadata><versioning><versions><version>1</version></versions></versioning></metadata>`)
			return
		}
		io.WriteString(w, `<project><groupId>fixture</groupId><artifactId>library</artifactId><version>1</version></project>`)
	}))
	defer server.Close()
	endpoint, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	cache := t.TempDir()
	for _, tc := range []struct {
		name                               string
		task, settings, cacheOffline, warm bool
	}{
		{name: "cold task", task: true},
		{name: "cold settings", settings: true},
		{name: "cold cache policy", cacheOffline: true},
		{name: "online warm", warm: true},
		{name: "cached task", task: true, warm: true},
		{name: "cached settings", settings: true, warm: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := requests.Load()
			ctx := repositoryTestContext(networkpolicy.WithOffline(context.Background(), tc.task), RepositoryPolicy{DependencyCache: dependencycache.Config{Directory: cache, Offline: tc.cacheOffline}})
			resolver := NewPomResolver(ctx, []M2Remote{newHttpRemote(*endpoint)})
			resolver.fetcher.settings = &UserConfig{offline: tc.settings}
			_, err := resolver.fetcher.FetchPom(ctx, Coordinate{GroupId: "fixture", ArtifactId: "library", Version: "1"})
			catalog := (&versionSelector{resolver: resolver}).readVersionCatalog(ctx, Coordinate{GroupId: "fixture", ArtifactId: "library"})
			if (err == nil) != tc.warm || catalog.valid != tc.warm {
				t.Fatalf("warm=%t POM=%v catalog=%+v", tc.warm, err, catalog)
			}
			want := before
			if tc.name == "online warm" {
				want += 2
			}
			if requests.Load() != want {
				t.Fatalf("network requests=%d want=%d", requests.Load(), want)
			}
		})
	}
}

func TestSettingsOfflinePrecedenceAndNativeArguments(t *testing.T) {
	home := isolatedMavenHome(t)
	for _, tc := range []struct {
		name, user, global string
		args               []string
		want               bool
	}{
		{"default", "", "", nil, false},
		{"global", "", "<offline>true</offline>", nil, true},
		{"user false overrides global", "<offline>false</offline>", "<offline>true</offline>", nil, false},
		{"user true", "<offline>true</offline>", "<offline>false</offline>", nil, true},
		{"short argument", "<offline>false</offline>", "", []string{"-o"}, true},
		{"long argument", "", "", []string{"--offline"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user, global := filepath.Join(home, "user.xml"), filepath.Join(home, "global.xml")
			writeProfilePom(t, user, "<settings>"+tc.user+"</settings>")
			writeProfilePom(t, global, "<settings>"+tc.global+"</settings>")
			args := append([]string{"-gs", global}, tc.args...)
			ctx := scanerr.WithCtx(toolver.WithConfig(context.Background(), &toolver.Config{Maven: toolver.Maven{MavenSettingPath: user, MavenVersion: "3", AdditionalArgs: args}}))
			got, err := GetMvnConfig(ctx, home)
			if err != nil || got == nil || got.offline != tc.want {
				t.Fatalf("settings=%+v err=%v", got, err)
			}
		})
	}
}

func TestOfflineDisablesAddedPublicRoutes(t *testing.T) {
	for _, native := range []bool{false, true} {
		t.Run(fmt.Sprint(native), func(t *testing.T) {
			ctx := repositoryTestContext(networkpolicy.WithOffline(context.Background(), !native), RepositoryPolicy{AuditPublicFallback: true})
			resolver := NewPomResolver(ctx, nil)
			resolver.fetcher.settings = &UserConfig{offline: native}
			if sources := resolver.fetcher.repositorySources(ctx, Coordinate{Version: "1"}, true); len(sources) != 0 {
				t.Fatalf("offline public routes=%d", len(sources))
			}
		})
	}
}
