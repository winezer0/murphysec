package api

import (
	"context"
	"time"

	"github.com/winezer0/murphysec/v3/model"
)

func QueryResult(ctx context.Context, client *Client, subtaskId string) (r *model.ScanResultResponse, e error) {
	if ctx == nil {
		ctx = context.Background()
	}
	client = client.WithContext(ctx)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		if e = ctx.Err(); e != nil {
			return nil, e
		}
		r, e = QueryResultImmediately(client, subtaskId)
		if e != nil {
			return nil, e
		}
		if r.Complete {
			return r, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

func QueryResultImmediately(client *Client, subtaskId string) (r *model.ScanResultResponse, e error) {
	checkNotNull(client)
	e = client.DoJson(client.PostJson(joinURL(client.baseUrl, "/platform3/v3/client/result"), map[string]any{"subtask_id": subtaskId}), &r)
	return
}
