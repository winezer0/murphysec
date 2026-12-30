package maven

import (
	"encoding/json"
	"errors"
	"io"
	"os"
)

// PluginGraphOutput maven dependency-graph.json file
type PluginGraphOutput struct {
	GraphName string `json:"graphName"`
	Artifacts []struct {
		GroupId     string   `json:"groupId"`
		ArtifactId  string   `json:"artifactId"`
		Optional    bool     `json:"optional"`
		Scopes      []string `json:"scopes"`
		Version     string   `json:"version"`
		Types       []string `json:"types"`
		Classifiers []string `json:"classifiers"`
	} `json:"artifacts"`
	Dependencies []struct {
		NumericFrom int    `json:"numericFrom"`
		NumericTo   int    `json:"numericTo"`
		Resolution  string `json:"resolution"`
		Version     string `json:"version"`
	} `json:"dependencies"`
}

// ReadFromFile dependency-graph.json
func (d *PluginGraphOutput) ReadFromFile(path string) (err error) {
	file, e := os.Open(path)
	if e != nil {
		return ErrBadDepsGraph.DetailedWrap("read graph file", e)
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	data, e := io.ReadAll(io.LimitReader(file, nativeGraphMaxBytes+1))
	if e != nil {
		return e
	}
	if len(data) > nativeGraphMaxBytes {
		return ErrBadDepsGraph.Detailed(nativeGraphExcessive)
	}
	g := PluginGraphOutput{}
	if e := json.Unmarshal(data, &g); e != nil {
		return ErrBadDepsGraph.Wrap(e)
	}
	*d = g
	return nil
}

func (d PluginGraphOutput) Tree() (*Dependency, error) {
	graph, err := indexSelectedGraph(d)
	if err != nil {
		return nil, err
	}
	return graph.project(), nil
}

func (d PluginGraphOutput) findRootNode() (int, error) {
	candidate := make([]bool, len(d.Artifacts))
	for _, it := range d.Dependencies {
		if it.NumericTo >= len(candidate) {
			return 0, ErrBadDepsGraph.Detailed("numeric_to > len(artifacts)")
		}
		candidate[it.NumericTo] = true
	}
	root := -1
	for idx, it := range candidate {
		if !it {
			if root >= 0 {
				return 0, ErrBadDepsGraph.Detailed(nativeGraphInvalid)
			}
			root = idx
		}
	}
	if root >= 0 {
		return root, nil
	}
	return 0, ErrBadDepsGraph.Detailed("root node not found")
}
