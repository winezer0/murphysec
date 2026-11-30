package nocrlfpipe

import (
	"bytes"
	"github.com/stretchr/testify/assert"
	"github.com/winezer0/murphysec/v3/utils/must"
	"testing"
)

func TestNoCrLfWriter_Write(t *testing.T) {
	var a = "foo\r\nbar"
	var buf = &bytes.Buffer{}
	must.A(NewNoCrlfWriter(buf).Write([]byte(a)))
	assert.Equal(t, "foobar", buf.String())
	assert.NotEqual(t, "foobar", a)
}
