package maven

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/antchfx/xmlquery"
	"github.com/mitchellh/go-homedir"
	"github.com/winezer0/murphysec/v3/env"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/toolver"
	"github.com/winezer0/murphysec/v3/utils"
	"github.com/winezer0/murphysec/v3/utils/must"
	"go.uber.org/zap"
)

type UserConfig struct {
	Remotes []string
	Repo    string
}

func (u UserConfig) String() string {
	return fmt.Sprintf("[Repo=%s, Mirrors=%s]", u.Repo, strings.Join(u.Remotes, ","))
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

func GetMvnConfig(ctx context.Context) (*UserConfig, error) {
	if ctx == nil {
		ctx = context.TODO()
	}
	logger := logctx.Use(ctx)
	var node *xmlquery.Node
	for _, p := range mavenSettingsPaths(ctx) {
		logger.Debug("Reading maven settings", zap.String("path", p))
		if !utils.IsFile(p) {
			logger.Debug("not a file, skip")
			continue
		}
		data, e := os.ReadFile(p)
		if e != nil {
			logger.Warn("Read failed", zap.Error(e))
			continue
		}
		node, e = xmlquery.Parse(bytes.NewReader(data))
		if e != nil {
			logger.Warn("Parse failed", zap.Error(e))
			continue
		}
		break
	}
	uc, err := defaultUserConfig()
	if err != nil {
		return nil, err
	}
	if node == nil {
		logger.Info("No maven settings found, use default config")
		return uc, nil
	}

	// Seed the local repository with Maven's default before parsing. A
	// settings.xml usually exists but rarely declares <localRepository>; when
	// that element is absent the repository must fall back to ~/.m2/repository
	// rather than staying empty. Leaving it empty made the local repository
	// unusable, so every parent pom had to be fetched over the network and an
	// air-gapped scan resolved nothing.
	var mirrors []string
	for _, it := range xmlquery.Find(node, "/settings/mirrors/mirror") {
		url := xmlquery.FindOne(it, "url")
		if url == nil {
			continue
		}
		mirrors = append(mirrors, url.InnerText())
	}
	if n := xmlquery.FindOne(node, "/settings/localRepository"); n != nil {
		uc.Repo = strings.ReplaceAll(n.InnerText(), "${user.home}", must.A(homedir.Dir()))
	}
	uc.Remotes = append(mirrors, uc.Remotes...)
	return uc, nil
}

func locateMvnInstallPath(ctx context.Context) string {
	logger := logctx.Use(ctx)
	cmdPath := locateMvnCmdPath()
	if cmdPath == "" {
		return ""
	}
	fp, e := filepath.EvalSymlinks(cmdPath)
	if e != nil {
		return ""
	}
	p := filepath.Dir(filepath.Dir(fp))
	logger.Sugar().Debugf("Maven install at: %s", p)
	return p
}

func mavenSettingsPaths(ctx context.Context) (paths []string) {
	// specified path
	var toolConfig = toolver.Get(ctx)
	if toolConfig.Maven.MavenSettingPath != "" {
		paths = append(paths, toolConfig.Maven.MavenSettingPath)
	}
	// user path
	var homeDir = os.Getenv("M2_HOME")
	if homeDir == "" {
		if b, e := homedir.Dir(); e == nil {
			homeDir = filepath.Join(b, ".m2")
		}
	}
	if homeDir != "" {
		paths = append(paths, filepath.Join(homeDir, "settings.xml"))
	}

	// install path
	base := locateMvnInstallPath(ctx)
	var candidate = []string{"conf/settings.xml"}
	if runtime.GOOS == "darwin" {
		candidate = append(candidate, "libexec/conf/settings.xml")
	}
	for _, s := range candidate {
		paths = append(paths, filepath.Join(base, s))
	}
	return
}
