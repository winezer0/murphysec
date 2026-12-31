package maven

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/winezer0/murphysec/v4/env"
	"github.com/winezer0/murphysec/v4/infra/logctx"
	"github.com/winezer0/murphysec/v4/scanerr"
	"github.com/winezer0/murphysec/v4/toolver"
	"github.com/winezer0/processkit/processrunner"
	"go.uber.org/zap"
)

type MvnCommandInfo struct {
	Path             string `json:"path"`
	MvnVersion       string `json:"mvn_version"`
	UserSettingsPath string `json:"user_settings_path"`
	JavaHome         string `json:"java_home"`

	AdditionalArgs []string `json:"additional_args,omitempty"`

	AdditionalPrependArgs []string `json:"additional_prepend_args,omitempty"`
}

func (m MvnCommandInfo) String() string {
	return fmt.Sprintf("MavenCommand: %s, JavaHome: %s, MavenVersion: %s, UserSettings: %s", m.Path, m.JavaHome, m.MvnVersion, m.UserSettingsPath)
}

func (m MvnCommandInfo) Command(ctx context.Context, args ...string) *exec.Cmd {
	if ctx == nil {
		ctx = context.TODO()
	}
	var _args = make([]string, 0)
	_args = append(_args, m.AdditionalPrependArgs...)
	if m.UserSettingsPath != "" {
		_args = append(_args, "--settings", m.UserSettingsPath)
	}
	_args = append(_args, "--batch-mode")
	_args = append(_args, args...)
	_args = append(_args, m.AdditionalArgs...)
	cmd := exec.CommandContext(ctx, m.Path, _args...)
	if m.JavaHome != "" {
		cmd.Env = os.Environ()
		cmd.Env = append(cmd.Env, "JAVA_HOME="+m.JavaHome)
	}
	return cmd
}

// CheckMvnCommand probes the current scan's Maven configuration without storing
// process-wide results. Build-off policy is checked before any process launch.
func CheckMvnCommand(ctx context.Context, isNoBuild bool) (info *MvnCommandInfo, err error) {
	if isNoBuild {
		return nil, ErrMvnDisabled
	}
	if env.DisableMvnCommand {
		return nil, ErrMvnDisabled.Detailed("environment variable NO_MVN set")
	}
	if env.DoNotBuild {
		return nil, ErrMvnDisabled.Detailed("environment variable DO_NOT_BUILD set")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var toolVer = toolver.Get(ctx)
	var logger = logctx.Use(ctx)

	info = &MvnCommandInfo{}
	info.Path = toolVer.Maven.MavenCommand
	if info.Path == "" {
		info.Path = getMvnCommandOs()
		logger.Sugar().Infof("Use system mvn command: %s", info.Path)
	}
	if info.Path == "" {
		return nil, ErrMvnNotFound
	}
	info.JavaHome = toolVer.Maven.JavaHome
	info.UserSettingsPath = toolVer.Maven.MavenSettingPath
	info.AdditionalArgs = append([]string(nil), toolVer.Maven.AdditionalArgs...)
	info.AdditionalPrependArgs = append([]string(nil), toolVer.Maven.AdditionalPrependArgs...)
	// check version
	ver, e := checkMvnVersion(ctx, info.Path, info.JavaHome)
	if e != nil {
		return nil, e
	}
	info.MvnVersion = ver
	return
}

func locateMvnCmdPath() string {
	return getMvnCommandOs()
}

const (
	mavenProbeTimeout         = 8 * time.Second
	mavenProbeOutputBytes     = 64 << 10
	mavenProbeProcessName     = "maven-version"
	mavenProbeFinishedLog     = "Maven version probe finished"
	mavenDiscoveryFallbackLog = "Maven discovery failed; using static parser"
	mavenDiscoveryFailure     = "Maven executable discovery failed; static dependency parsing retained: %v"
	mavenProbeFallbackMessage = "Maven version probe failed; static dependency parsing retained: %v"
	mavenProbeInvalidResponse = "version response did not identify Apache Maven"
)

func executeMvnVersion(ctx context.Context, mvnPath string, javaHome string) (string, error) {
	logger := logctx.Use(ctx)
	ctx, cancel := context.WithTimeout(ctx, mavenProbeTimeout)
	defer cancel()
	invocation := processrunner.Invocation{
		Name: mavenProbeProcessName, Binary: mvnPath,
		Args:         []string{"--version", "--batch-mode"},
		CaptureBytes: mavenProbeOutputBytes, RequireCompleteOutput: true,
	}
	if javaHome != "" {
		invocation.Environment = map[string]string{pluginGraphJavaHomeEnvironment: javaHome}
	}
	result, err := processrunner.Run(ctx, invocation, processrunner.RunOptions{})
	logger.Info(mavenProbeFinishedLog, zap.Any("execution", result.Snapshot))
	err = errors.Join(ctx.Err(), err)
	if err != nil {
		return "", ErrCheckMvnVersion.Wrap(err)
	}
	return string(result.Output), nil
}

// recordMavenProbeFailure preserves the reason for static fallback without
// publishing raw subprocess output or environment values.
func recordMavenProbeFailure(ctx context.Context, err error) {
	if ctx.Err() != nil {
		return
	}
	kind := scanerr.KindMavenFailed
	message := mavenProbeFallbackMessage
	if errors.Is(err, ErrMvnNotFound) {
		kind = scanerr.KindMavenNotFound
		message = mavenDiscoveryFailure
	}
	if errors.Is(err, context.DeadlineExceeded) {
		kind = scanerr.KindMavenTimeout
	}
	scanerr.Add(ctx, scanerr.Param{Kind: kind, Content: fmt.Sprintf(message, err)})
	logctx.Use(ctx).Warn(mavenDiscoveryFallbackLog, zap.Error(err))
}

func checkMvnVersion(ctx context.Context, mvnPath string, javaHome string) (string, error) {
	var logger = logctx.Use(ctx)
	output, err := executeMvnVersion(ctx, mvnPath, javaHome)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if (runtime.GOOS == "linux" || runtime.GOOS == "darwin") && errors.Is(err, os.ErrPermission) {
			logger.Warn("System is linux or darwin, try to grant executable permission")
			if chmodErr := os.Chmod(mvnPath, 0755); chmodErr != nil {
				return "", ErrCheckMvnVersion.Wrap(chmodErr)
			}
			logger.Warn("Retry...")
			output, err = executeMvnVersion(ctx, mvnPath, javaHome)
		}
		if err != nil {
			return "", err
		}
	}
	for _, s := range strings.Split(strings.TrimSpace(output), "\n") {
		logger.Sugar().Infof("> %s", s)
	}
	ver := parseMvnVersion(output)
	if ver == "" {
		return "", ErrCheckMvnVersion.Detailed(mavenProbeInvalidResponse)
	}
	return ver, nil
}

func parseMvnVersion(input string) string {
	versionPattern := regexp.MustCompile(`Apache Maven (\d+(?:\.[\dA-Za-z_-]+)+)`)
	lines := strings.Split(input, "\n")
	for i := range lines {
		lines[i] = strings.TrimSpace(lines[i])
	}
	for _, it := range lines {
		line := strings.TrimSpace(it)
		if m := versionPattern.FindStringSubmatch(line); m != nil {
			return m[1]
		}
	}
	return ""
}

func getMvnCommandOs() string {
	p, e := exec.LookPath("mvn")
	if e != nil {
		return ""
	}
	if filepath.IsAbs(p) {
		return p
	}
	if p, e := filepath.Abs(p); e == nil {
		return p
	}
	return ""
}
