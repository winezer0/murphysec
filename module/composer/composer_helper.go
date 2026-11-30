package composer

import (
	"context"
	"github.com/winezer0/murphysec/v3/errors"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/infra/logpipe"
	"os/exec"
)

func doComposerInstall(ctx context.Context, projectDir string) error {
	composerPath, e := exec.LookPath("composer")
	if e != nil {
		return errors.WithCause(ErrNoComposerFound, e)
	}
	logger := logctx.Use(ctx)
	c := exec.CommandContext(ctx, composerPath, "install", "--ignore-platform-reqs", "--no-progress", "--no-dev", "--no-autoloader", "--no-scripts", "--no-interaction")
	c.Dir = projectDir
	logger.Sugar().Infof("Command: %s", c.String())
	defer logger.Info("doComposerInstall terminated")
	lp := logpipe.New(logger, "composer")
	defer lp.Close()
	c.Stderr = lp
	c.Stdout = lp
	if e := c.Run(); e != nil {
		return errors.Wrap(e, "composer install command execute failed")
	}
	return nil
}
