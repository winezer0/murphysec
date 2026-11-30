package api

import (
	"context"
	"errors"
	"net/url"
	"testing"

	"github.com/winezer0/murphysec/v3/utils/must"
)

func TestJoinURL(t *testing.T) {
	t.Log(joinURL(must.A(url.Parse("https://iseki.space/")), "/aa/b"))
}

func TestQueryResultHonorsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := QueryResult(ctx, &Client{}, "subtask")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("QueryResult() error = %v, want %v", err, context.Canceled)
	}
}
