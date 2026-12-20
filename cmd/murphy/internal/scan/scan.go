package scan

import (
	"context"
	"time"

	"github.com/winezer0/murphysec/v3/envinspection"
	"github.com/winezer0/murphysec/v3/infra/exitcode"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/sca"
)

func envScanSbomOnly(ctx context.Context, timeout time.Duration) (task *model.ScanTask, err error) {
	task = &model.ScanTask{}
	ctx = model.WithScanTask(ctx, task)
	err = envinspection.InspectEnv(ctx, scanProcess, timeout)
	return
}

func scanSbomOnly(ctx context.Context, dir string) {
	task := &model.ScanTask{ProjectPath: dir, Build: buildMode, MavenModuleName: append([]string(nil), mavenModuleName...), SkipSkillScan: skipSkills}
	err := sca.ScanTask(ctx, task)
	warnings := scanWarningDetails(ctx)
	code := sbomScanExitCode(task, err, warnings)
	exitcode.Set(code)
	reportSBOMScanOutcome(code, err, warnings)
	doSBOMOnlyPrint(ctx, task)
}
