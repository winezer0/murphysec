package api

import (
	"net/url"
	"testing"

	"github.com/winezer0/murphysec/utils/must"
)

func TestJoinURL(t *testing.T) {
	t.Log(joinURL(must.A(url.Parse("https://iseki.space/")), "/aa/b"))
}
