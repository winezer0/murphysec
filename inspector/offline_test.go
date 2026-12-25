package inspector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/winezer0/murphysec/v3/infra/networkpolicy"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/scanerr"
)

func TestOfflineAuditCatalogHonorsTaskRestriction(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { requests.Add(1); w.WriteHeader(http.StatusOK) }))
	defer server.Close()
	registries, err := json.Marshal(map[string]string{"npm": server.URL})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SCA_VERSION_REGISTRIES", string(registries))
	t.Setenv("SCA_VERSION_DIRECTORY_OFFLINE", "false")
	t.Setenv("SCA_VERSION_DIRECTORY_CACHE", t.TempDir())
	ctx := scanerr.WithCtx(networkpolicy.WithOffline(context.Background(), true))
	input := []model.DependencyItem{{Component: model.Component{CompName: "fixture", DeclaredVersion: ">=1.0.0 <2.0.0", EcoRepo: model.EcoRepo{Ecosystem: "npm"}}}}
	if _, err := AuditCandidates(ctx, input); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 0 || input[0].CompVersion != "" {
		t.Fatal("offline catalog requested network or changed facts")
	}
}
