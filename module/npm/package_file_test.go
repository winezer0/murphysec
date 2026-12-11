package npm

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParsePkgFileWorkspacesFormats(t *testing.T) {
	testCases := []struct {
		name     string
		manifest string
		want     []string
		wantErr  bool
	}{
		{
			name:     "array",
			manifest: `{"workspaces":["packages/*","apps/*"]}`,
			want:     []string{"packages/*", "apps/*"},
		},
		{
			name:     "object with packages and nohoist",
			manifest: `{"workspaces":{"packages":["packages/*"],"nohoist":["**/react-native"]}}`,
			want:     []string{"packages/*"},
		},
		{
			name:     "null",
			manifest: `{"workspaces":null}`,
		},
		{
			name:     "object without packages",
			manifest: `{"workspaces":{"nohoist":["**/react-native"]}}`,
		},
		{
			name:     "object packages must be an array",
			manifest: `{"workspaces":{"packages":"packages/*"}}`,
			wantErr:  true,
		},
		{
			name:     "unsupported scalar",
			manifest: `{"workspaces":"packages/*"}`,
			wantErr:  true,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pkg, err := parsePkgFile([]byte(tc.manifest))
			if tc.wantErr {
				assert.Error(t, err)
				return
			}
			if assert.NoError(t, err) {
				assert.Equal(t, tc.want, []string(pkg.Workspaces))
			}
		})
	}
}
