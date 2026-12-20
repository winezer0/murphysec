package maven

import (
	"bytes"
	"encoding/xml"
)

// Plugin configuration needs a nested XML tree. gopom.Properties flattens
// configuration, losing artifactSet/excludes and execution-level settings.
type packagingNode struct {
	uncertain bool
	XMLName   xml.Name
	Value     string          `xml:",chardata"`
	Attrs     []xml.Attr      `xml:",any,attr"`
	Children  []packagingNode `xml:",any"`
}

func (n packagingNode) child(name string) packagingNode {
	for _, child := range n.Children {
		if child.XMLName.Local == name {
			return child
		}
	}
	return packagingNode{}
}

type packagingProject struct {
	Packaging string         `xml:"packaging"`
	Build     packagingBuild `xml:"build"`
	Profiles  []struct {
		ID    string         `xml:"id"`
		Build packagingBuild `xml:"build"`
	} `xml:"profiles>profile"`
}

type packagingBuild struct {
	Plugins    []packagingPlugin `xml:"plugins>plugin"`
	Managed    []packagingPlugin `xml:"pluginManagement>plugins>plugin"`
	Extensions []packagingNode   `xml:"extensions>extension"`
}

type packagingPlugin struct {
	Extensions    string               `xml:"extensions"`
	Group         string               `xml:"groupId"`
	Artifact      string               `xml:"artifactId"`
	Version       string               `xml:"version"`
	Inherited     string               `xml:"inherited"`
	Configuration packagingNode        `xml:"configuration"`
	Executions    []packagingExecution `xml:"executions>execution"`
}

type packagingExecution struct {
	ID            string        `xml:"id"`
	Phase         string        `xml:"phase"`
	Inherited     string        `xml:"inherited"`
	Goals         []string      `xml:"goals>goal"`
	Configuration packagingNode `xml:"configuration"`
}

func parseUnresolvedPom(data []byte) (*UnresolvedPom, error) {
	project, err := parsePom(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	var packaging packagingProject
	decoder := xml.NewDecoder(bytes.NewReader(data))
	decoder.CharsetReader = pomCharsetReader(bytes.NewReader(data))
	if err := decoder.Decode(&packaging); err != nil {
		return nil, ErrParsePomFailed.Wrap(err)
	}
	return &UnresolvedPom{Project: project, packaging: &packaging}, nil
}
