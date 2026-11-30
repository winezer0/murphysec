package conan

import (
	"context"
	"github.com/pkg/errors"
	"github.com/winezer0/murphysec/v3/utils/must"
	"os/exec"
	"testing"
)

func TestGetConanVersion(t *testing.T) {
	_, e := exec.LookPath("conan")
	if errors.Is(e, exec.ErrNotFound) {
		t.Skip("Conan not found in test environment, test skipped.")
		return
	}
	t.Log(GetConanVersion(context.TODO(), must.A(LocateConan(context.TODO()))))
}
