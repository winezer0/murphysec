package api

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"os"

	"github.com/winezer0/murphysec/v3/env"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/utils"
	"github.com/winezer0/murphysec/v3/utils/must"
)

func SubmitSBOM(ctx context.Context, client *Client) error {
	return submitSBOM(ctx, client, env.StorageUploadSBom)
}

// SubmitSBOMWithoutFile uploads the task SBOM without writing a local copy.
// It is intended for library callers that need a side-effect-free API.
func SubmitSBOMWithoutFile(ctx context.Context, client *Client) error {
	return submitSBOM(ctx, client, "")
}

func submitSBOM(ctx context.Context, client *Client, storagePath string) error {
	checkNotNull(client)
	task := model.UseScanTask(ctx)
	var subtaskId = task.SubtaskId
	var modules = task.Modules
	for i := range modules {
		for j := range modules[i].Dependencies {
			modules[i].Dependencies[j].Postprocess()
		}
	}
	var codeFragments = task.CodeFragments
	must.NotZero(subtaskId)
	var req = map[string]any{
		"subtask_id":      subtaskId,
		"modules":         utils.NoNilSlice(modules),
		"code_fragments":  utils.NoNilSlice(codeFragments),
		"scan_warnings":   scanerr.GetAll(ctx),
		"project_license": task.ProjectLicense,
	}
	if storagePath != "" {
		var f = must.A(os.OpenFile(storagePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0666))
		var bf = bufio.NewWriter(f)
		var encoder = json.NewEncoder(bf)
		must.M(encoder.Encode(req))
		must.M(bf.Flush())
		must.M(f.Close())
	}
	var body *http.Request
	if task.MaxSbomVersion == "v1" {
		body = client.PostSpecialJson(joinURL(client.baseUrl, "/platform3/v3/client/upload_data"), req)
	} else {
		body = client.PostJson(joinURL(client.baseUrl, "/platform3/v3/client/upload_data"), req)
	}
	return client.DoJson(body, nil)
}
