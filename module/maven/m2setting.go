package maven

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/mitchellh/go-homedir"
	"github.com/vifraa/gopom"
	"github.com/winezer0/murphysec/v3/env"
	"github.com/winezer0/murphysec/v3/toolver"
)

type UserConfig struct {
	offline      bool
	Remotes      []string
	Repo         string
	mirrors      []repositoryMirror
	servers      map[string]repositoryCredentials
	repositories []gopom.Repository
	profiles     mavenProfileSettings
	proxies      []repositoryProxy
	semantics    mavenSemantics
}

func (u UserConfig) String() string {
	remotes := make([]string, 0, len(u.Remotes))
	for _, remote := range u.Remotes {
		if parsed, err := url.Parse(remote); err == nil {
			parsed.User = nil
			parsed.RawQuery = ""
			parsed.Fragment = ""
			remotes = append(remotes, parsed.String())
		}
	}
	return fmt.Sprintf("[Repo=%s, Remotes=%s]", u.Repo, strings.Join(remotes, ","))
}

func defaultUserConfig() (*UserConfig, error) {
	p, err := homedir.Expand("~/.m2/repository")
	if err != nil {
		return nil, err
	}
	u := &UserConfig{
		Remotes: nil,
		Repo:    p,
	}
	if env.MavenCentral != "" {
		u.Remotes = append(u.Remotes, env.MavenCentral)
	}
	return u, nil
}

// GetMvnConfig merges settings with user entries dominant. Project settings
// participate only when explicit or Wrapper evidence selects Maven 4 semantics.
// Explicit paths replace their corresponding defaults. projectDir is the Maven
// working directory (empty uses the current directory). On settings errors the
// returned config retains independent valid layers and local evidence; callers
// must report the error without treating the configuration as complete.
func GetMvnConfig(ctx context.Context, projectDir string) (*UserConfig, error) {
	if ctx == nil {
		ctx = context.TODO()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	uc, err := defaultUserConfig()
	if err != nil {
		return nil, err
	}
	inputs, err := selectMavenSettingsInputs(ctx, projectDir)
	if err != nil {
		return nil, err
	}
	uc.semantics = inputs.semantics
	uc.offline = inputs.offline
	global, globalErr := readMavenSettings(inputs.global.path, inputs.global.required)
	user, userErr := readMavenSettings(inputs.user.path, inputs.user.required)
	project, projectErr := inputs.readProjectSettings()
	loadErr := errors.Join(globalErr, projectErr, userErr)
	settings := mergeMavenSettings(user, mergeMavenSettings(project, global))
	settings = settingsForSemantics(ctx, settings, inputs.semantics)
	if loadErr != nil || inputs.projectUnsupported {
		// A failed layer may have contained a mirror or network policy. Never
		// introduce the implicit public registry as a recovery destination.
		uc.Remotes = nil
	}
	if settings == nil {
		return uc, loadErr
	}
	uc.offline = uc.offline || settings.Offline != nil && *settings.Offline
	if inputs.semantics == mavenSemantics4 && (len(settings.Repositories) > 0 || len(settings.PluginRepositories) > 0) {
		// Maven 4 only supplies the legacy implicit Central repository when
		// neither top-level repository collection is explicitly configured.
		uc.Remotes = nil
	}

	// Seed the local repository with Maven's default before parsing. A
	// settings.xml usually exists but rarely declares <localRepository>; when
	// that element is absent the repository must fall back to ~/.m2/repository
	// rather than staying empty. Leaving it empty made the local repository
	// unusable, so every parent pom had to be fetched over the network and an
	// air-gapped scan resolved nothing.
	if settings.LocalRepository != "" {
		uc.Repo = settingsValue(settings.LocalRepository)
	}
	uc.configureRepositories(ctx, settings)
	return uc, loadErr
}

const (
	invalidMavenSettings    = "Invalid Maven settings XML"
	unreadableMavenSettings = "Could not read Maven settings"
)

func readMavenSettings(path string, required bool) (*mavenSettings, error) {
	if path == "" {
		if required {
			return nil, fmt.Errorf("%s: empty path", unreadableMavenSettings)
		}
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) && !required {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s %q: %w", unreadableMavenSettings, path, err)
	}
	var settings mavenSettings
	if xml.Unmarshal(data, &settings) != nil {
		// XML errors can contain element names controlled by credential input.
		return nil, fmt.Errorf("%s %q", invalidMavenSettings, path)
	}
	return &settings, nil
}

func locateMvnInstallPath(ctx context.Context) string {
	cmdPath := toolver.Get(ctx).Maven.MavenCommand
	if cmdPath == "" {
		for _, name := range []string{"MAVEN_HOME", "M2_HOME"} {
			if home := os.Getenv(name); home != "" {
				return home
			}
		}
		cmdPath = locateMvnCmdPath()
	}
	if cmdPath == "" {
		return ""
	}
	if !filepath.IsAbs(cmdPath) {
		resolved, err := exec.LookPath(cmdPath)
		if err != nil {
			return ""
		}
		cmdPath = resolved
	}
	fp, e := filepath.EvalSymlinks(cmdPath)
	if e != nil {
		return ""
	}
	p := filepath.Dir(filepath.Dir(fp))
	return p
}

func mavenSettingsPaths(ctx context.Context) (paths []string) {
	base := locateMvnInstallPath(ctx)
	global := ""
	if base != "" {
		global = filepath.Join(base, "conf", "settings.xml")
		if runtime.GOOS == "darwin" {
			if _, err := os.Stat(global); os.IsNotExist(err) {
				global = filepath.Join(base, "libexec", "conf", "settings.xml")
			}
		}
	}
	user := toolver.Get(ctx).Maven.MavenSettingPath
	if user == "" {
		user = filepath.Join(mustUserHome(), ".m2", "settings.xml")
	}
	return []string{global, user}
}
