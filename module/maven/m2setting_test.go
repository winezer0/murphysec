package maven

import (
	"context"
	"github.com/winezer0/murphysec/v3/utils/must"
	"testing"
)

func TestGetMvnConfig(t *testing.T) {
	t.Log(must.A(GetMvnConfig(context.TODO())))
}
