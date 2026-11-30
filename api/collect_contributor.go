package api

import (
	"context"
	"github.com/winezer0/murphysec/collect"
)

func ReportCollectedContributors(ctx context.Context, client *Client, data *collect.ContributorUpload) {
	_ = client.DoJson(client.PostJson(joinURL(client.baseUrl, "/committer/save"), data), nil)
}
