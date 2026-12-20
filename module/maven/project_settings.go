package maven

import (
	"context"

	"github.com/winezer0/murphysec/v3/scanerr"
)

const mavenSettingsRepositoriesUnsupported = "Top-level settings repositories require Maven 4 version evidence; they were not applied"

// Project settings have lower trust than user/installation settings. Apply the
// Maven 4 restrictions before merging, so stripped project values cannot leak
// into later repository, proxy or credential assembly.
func (s mavenSettingsInputs) readProjectSettings() (*mavenSettings, error) {
	if s.semantics != mavenSemantics4 {
		return nil, nil
	}
	settings, err := readMavenSettings(s.project.path, s.project.required)
	if settings == nil {
		return nil, err
	}
	settings.LocalRepository = ""
	settings.Proxies = nil
	for i := range settings.Servers {
		settings.Servers[i].Username = ""
		settings.Servers[i].Password = ""
	}
	return settings, err
}

func settingsForSemantics(ctx context.Context, settings *mavenSettings, semantics mavenSemantics) *mavenSettings {
	if settings == nil || semantics == mavenSemantics4 {
		return settings
	}
	if len(settings.Repositories) > 0 || len(settings.PluginRepositories) > 0 {
		scanerr.Add(ctx, scanerr.Param{Kind: scanerr.KindMavenSettingsUnsupported, Content: mavenSettingsRepositoriesUnsupported})
	}
	settings.Repositories = nil
	settings.PluginRepositories = nil
	return settings
}
