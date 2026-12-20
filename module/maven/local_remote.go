package maven

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func newLocalRemote(basePath string) M2Remote {
	return &localRemote{basePath: basePath}
}

// catalogFiles includes Maven's repository-ID-specific cached metadata files.
// A missing local catalog does not prevent trying the configured HTTP remotes.
func (l *localRemote) catalogFiles(base string) []string {
	files := []string{"maven-metadata.xml", "maven-metadata-local.xml"}
	entries, err := os.ReadDir(filepath.Join(l.basePath, filepath.FromSlash(base)))
	if err != nil {
		return files
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() && strings.HasPrefix(name, "maven-metadata-") && strings.HasSuffix(name, ".xml") && name != "maven-metadata-local.xml" {
			files = append(files, name)
		}
	}
	return files
}

type localRemote struct {
	basePath string
}

func (l *localRemote) GetPath(_ context.Context, path string) ([]byte, error) {
	data, e := os.ReadFile(filepath.Join(l.basePath, path))
	if e != nil {
		return nil, ErrRemoteNoResource
	}
	return data, nil
}

func (l *localRemote) String() string {
	return "LocalFetcher[basePath=" + l.basePath + "]"
}

var _ fmt.Stringer = (*localRemote)(nil)
var _ M2Remote = (*localRemote)(nil)
