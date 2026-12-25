package maven

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/toolver"
)

const (
	mavenOfflineShortArgument       = "-o"
	mavenOfflineLongArgument        = "--offline"
	mavenSettingsArgumentMissing    = "Maven settings option requires a file path"
	mavenProjectSettingsUnsupported = "Maven project settings are not supported by native parsing; dependency data may be incomplete"
)

type settingsInput struct {
	path     string
	required bool
}

type mavenSettingsInputs struct {
	offline               bool
	global, user, project settingsInput
	projectUnsupported    bool
	semantics             mavenSemantics
}

func selectMavenSettingsInputs(ctx context.Context, directory string) (mavenSettingsInputs, error) {
	base, err := filepath.Abs(directory)
	if err != nil {
		return mavenSettingsInputs{}, err
	}
	paths := mavenSettingsPaths(ctx)
	inputs := mavenSettingsInputs{global: settingsInput{path: paths[0]}, user: settingsInput{path: paths[1]}, project: settingsInput{path: findMavenProjectSettings(base)}}
	config := toolver.Get(ctx).Maven
	args := append([]string(nil), config.AdditionalPrependArgs...)
	if config.MavenSettingPath != "" {
		args = append(args, "--settings", config.MavenSettingPath)
	}
	args = append(args, config.AdditionalArgs...)
	inputs.parseArguments(ctx, args)
	inputs.global.path = settingsInputPath(base, inputs.global.path)
	inputs.user.path = settingsInputPath(base, inputs.user.path)
	inputs.project.path = settingsInputPath(base, inputs.project.path)
	inputs.semantics = selectMavenSemantics(ctx, base)
	inputs.projectUnsupported = inputs.reportProjectSettings(ctx)
	return inputs, nil
}

func (s *mavenSettingsInputs) parseArguments(ctx context.Context, args []string) {
	for i := 0; i < len(args); i++ {
		flag, value, inline := strings.Cut(args[i], "=")
		var target *settingsInput
		switch flag {
		case mavenOfflineShortArgument, mavenOfflineLongArgument:
			s.offline = true
			continue
		case "-gs", "--global-settings", "-is", "--install-settings":
			target = &s.global
		case "-s", "--settings":
			target = &s.user
		case "-ps", "--project-settings":
			target = &s.project
		default:
			continue
		}
		if !inline && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			i++
			value = args[i]
		}
		*target = settingsInput{path: value, required: true}
		if value == "" {
			scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenSettingsResolution, Content: mavenSettingsArgumentMissing})
		}
	}
}

func settingsInputPath(base, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(base, path)
}

func findMavenProjectSettings(directory string) string {
	for {
		if info, err := os.Stat(filepath.Join(directory, ".mvn")); err == nil && info.IsDir() {
			return filepath.Join(directory, ".mvn", "settings.xml")
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			return ""
		}
		directory = parent
	}
}

func (s mavenSettingsInputs) reportProjectSettings(ctx context.Context) bool {
	if s.semantics == mavenSemantics4 || (s.semantics == mavenSemantics3 && !s.project.required) {
		return false
	}
	if s.project.path == "" && !s.project.required {
		return false
	}
	_, err := os.Stat(s.project.path)
	if os.IsNotExist(err) && !s.project.required {
		return false
	}
	detail := mavenProjectSettingsUnsupported
	if s.semantics == mavenSemanticsUnknown {
		detail = mavenEvidenceMissing
	}
	if err != nil {
		detail = fmt.Sprintf("%s: %v", detail, err)
	}
	scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenSettingsUnsupported, Content: detail})
	return true
}
