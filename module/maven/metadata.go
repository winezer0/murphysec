package maven

import (
	"encoding/xml"
	"fmt"
	"io"
)

type Metadata struct {
	ModelVersion     string            `xml:"model_version,attr"`
	GroupId          string            `xml:"group_id"`
	ArtifactId       string            `xml:"artifact_id"`
	Version          string            `xml:"version"`
	SnapshotVersions []SnapshotVersion `xml:"versioning>snapshotVersions>snapshotVersion"`
}

func (m *Metadata) getPomVersionSnapshotSuffix() string {
	for _, it := range m.SnapshotVersions {
		if it.Extension == "pom" {
			return it.Value
		}
	}
	return ""
}

type SnapshotVersion struct {
	XMLName    xml.Name `xml:"snapshotVersion"`
	Classifier string   `xml:"classifier"`
	Extension  string   `xml:"extension"`
	Value      string   `xml:"value"`
	Updated    string   `xml:"updated"`
}

func parsePomVersionMeta(reader io.Reader) (*Metadata, error) {
	decoder := xml.NewDecoder(reader)
	decoder.CharsetReader = pomCharsetReader
	var metadata Metadata
	if e := decoder.Decode(&metadata); e != nil {
		return nil, fmt.Errorf("parse pom metadata: %w", e)
	}
	return &metadata, nil
}
