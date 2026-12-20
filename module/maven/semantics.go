package maven

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	javaprops "github.com/magiconair/properties"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/toolver"
)

type mavenSemantics uint8

type mavenSemanticsKey struct{}

const (
	mavenSemanticsUnknown mavenSemantics = iota
	mavenSemantics3
	mavenSemantics4
	mavenWrapperProperties = "maven-wrapper.properties"
	mavenDistributionURL   = "distributionUrl"
	mavenEvidenceLimit     = 64 << 10
	mavenEvidenceInvalid   = "Maven version evidence is invalid; version-specific configuration was not applied"
	mavenEvidenceConflict  = "Explicit Maven version overrides conflicting project Wrapper version"
	mavenEvidenceMissing   = "Maven version evidence is insufficient; version-specific configuration was not applied"
)

var mavenVersionPattern = regexp.MustCompile(`^(?:maven)?([34])(?:\.[0-9]+)*(?:[-.][A-Za-z0-9.-]+)?$`)
var mavenDistributionPattern = regexp.MustCompile(`^apache-maven-([34](?:\.[0-9]+)+(?:-[A-Za-z0-9.-]+)?)-bin\.(?:zip|tar\.gz)$`)

func parseMavenSemantics(version string) mavenSemantics {
	match := mavenVersionPattern.FindStringSubmatch(strings.TrimSpace(version))
	if len(match) == 0 {
		return mavenSemanticsUnknown
	}
	if match[1] == "3" {
		return mavenSemantics3
	}
	return mavenSemantics4
}

// selectMavenSemantics reads project metadata only; neither Wrapper nor the
// locally installed Maven executable is invoked to infer parsing behavior.
func selectMavenSemantics(ctx context.Context, directory string) mavenSemantics {
	explicit := toolver.Get(ctx).Maven.MavenVersion
	wrapper, err := wrapperMavenSemantics(directory)
	if explicit != "" {
		selected := parseMavenSemantics(explicit)
		if selected == mavenSemanticsUnknown {
			reportMavenSemantics(ctx, mavenEvidenceInvalid)
		} else if wrapper != mavenSemanticsUnknown && wrapper != selected {
			reportMavenSemantics(ctx, mavenEvidenceConflict)
		}
		return selected
	}
	if err != nil {
		reportMavenSemantics(ctx, mavenEvidenceInvalid)
	}
	return wrapper
}

func wrapperMavenSemantics(directory string) (mavenSemantics, error) {
	settings := findMavenProjectSettings(directory)
	if settings == "" {
		return mavenSemanticsUnknown, nil
	}
	path := filepath.Join(filepath.Dir(settings), "wrapper", mavenWrapperProperties)
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return mavenSemanticsUnknown, nil
	}
	if err != nil {
		return mavenSemanticsUnknown, err
	}
	data, readErr := io.ReadAll(io.LimitReader(f, mavenEvidenceLimit+1))
	closeErr := f.Close()
	if readErr != nil || closeErr != nil || len(data) > mavenEvidenceLimit {
		return mavenSemanticsUnknown, fmt.Errorf("%s", mavenEvidenceInvalid)
	}
	props := javaprops.NewProperties()
	props.DisableExpansion = true
	if err := props.Load(data, javaprops.UTF8); err != nil {
		return mavenSemanticsUnknown, err
	}
	distribution, err := url.Parse(props.GetString(mavenDistributionURL, ""))
	if err != nil {
		return mavenSemanticsUnknown, err
	}
	match := mavenDistributionPattern.FindStringSubmatch(filepath.Base(distribution.Path))
	if len(match) == 0 {
		return mavenSemanticsUnknown, fmt.Errorf("%s", mavenEvidenceInvalid)
	}
	return parseMavenSemantics(match[1]), nil
}

func reportMavenSemantics(ctx context.Context, content string) {
	scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenSemanticsUnknown, Content: content})
}
