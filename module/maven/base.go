package maven

import (
	"context"
	"path/filepath"

	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/utils"
)

type Inspector struct{}

func (Inspector) SupportFeature(feature model.InspectorFeature) bool {
	return false
}

func (Inspector) String() string {
	return "Maven"
}

func (Inspector) CheckDir(ctx context.Context, dir string) bool {
	return utils.IsFile(filepath.Join(dir, "pom.xml"))
}

func (Inspector) InspectProject(ctx context.Context) error {
	task := model.UseInspectionTask(ctx)
	modules, e := ScanMavenProject(ctx, task)
	if e != nil {
		return e
	}
	for _, it := range modules {
		task.AddModule(it)
	}
	return nil
}
