package v9

import (
	"context"
	"embed"
	_ "embed"
	"io"
	"io/fs"
	"strings"
	"testing"

	"github.com/repeale/fp-go"
	"github.com/stretchr/testify/assert"
	"github.com/winezer0/murphysec/v4/infra/logctx"
	"github.com/winezer0/murphysec/v4/utils/must"
	"go.uber.org/zap"
)

//go:embed testdata/*
var data embed.FS

func doTest0(reader io.Reader, t *testing.T) struct{} {
	tree, e := Parse(logctx.With(context.Background(), must.A(zap.NewDevelopment())), reader)
	assert.NoError(t, e)
	assert.NotNil(t, tree)
	return struct{}{}
}

func void[T, R any](f func(T) R) func(T) {
	return func(t T) { f(t) }
}

func TestParse(t *testing.T) {
	entries, e := data.ReadDir("testdata")
	assert.NoError(t, e)
	assert.NotEmpty(t, entries)
	e = fs.WalkDir(data, ".", func(path string, d fs.DirEntry, e error) error {
		assert.NoError(t, e)
		if d.IsDir() {
			return nil
		}
		t.Log(path)
		f, e := data.Open(path)
		assert.NoError(t, e)
		t.Run(path, void(fp.Curry2(doTest0)(f)))
		e = f.Close()
		assert.NoError(t, e)
		return e
	})
	assert.NoError(t, e)
}

func Test_splitNameVersion(t *testing.T) {
	n, v, _ := splitNameVersion("typescript-eslint@8.3.0(eslint@9.9.1(jiti@1.21.6))(typescript@5.5.4)")
	assert.Equal(t, "typescript-eslint", n)
	assert.Equal(t, "8.3.0", v)
}

func Test_splitRealVersion(t *testing.T) {
	assert.Equal(t, "8.3.0", splitRealVersionInVersionString("8.3.0(eslint@9.9.1(jiti@1.21.6))(typescript@5.5.4)"))
}

func TestScopedAliasAndPeerSnapshot(t *testing.T) {
	const suffix = "(peer@1.0.0)"
	for _, tc := range []struct{ input, name, version string }{
		{"@sxzz/popperjs-es@2.11.8" + suffix, "@sxzz/popperjs-es", "2.11.8"},
		{"plain@1.0.0" + suffix, "plain", "1.0.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name, version, peer := splitNameVersion(tc.input)
			if name != tc.name || version != tc.version || peer != suffix {
				t.Fatalf("%s => %s %s %s", tc.input, name, version, peer)
			}
		})
	}
	lock := "importers:\n  .:\n    dependencies:\n      alias: {version: '@scope/real@1.0.0(peer@1.0.0)'}\nsnapshots:\n  '@scope/real@1.0.0(peer@1.0.0)': {}\n"
	trees, err := Parse(t.Context(), strings.NewReader(lock))
	if err != nil || len(trees) != 1 || len(trees[0].Dependencies) != 1 {
		t.Fatalf("trees=%+v err=%v", trees, err)
	}
	dep := trees[0].Dependencies[0]
	if dep.CompName != "@scope/real" || dep.CompVersion != "1.0.0" || len(dep.Diagnostics) > 0 {
		t.Fatalf("scoped alias lost: %+v", dep)
	}
}
