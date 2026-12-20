package maven

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestMavenXMLCharsetPreservesComponentsAndEdges(t *testing.T) {
	for _, charset := range []string{"UTF-8", "ISO-8859-1", "US-ASCII"} {
		for _, padding := range []int{0, 5000, 22000} {
			t.Run(fmt.Sprintf("%s/%d", charset, padding), func(t *testing.T) {
				header := `<?xml version="1.0" encoding="` + charset + `"?><!--` + strings.Repeat("x", padding) + `-->`
				raw, err := parseUnresolvedPom([]byte(header + `<project>` + fixturePom("mail", "1", `<dependencies>`+fixtureDependency("activation", "1", "")+`</dependencies>`) + `</project>`))
				if err != nil {
					t.Fatal(err)
				}
				resolver := NewPomResolver(context.Background(), nil)
				resolver.addPom(raw)
				tree := BuildDepTree(context.Background(), resolver, raw.Coordinate())
				if len(tree.Children) != 1 || tree.Children[0].ArtifactId != "activation" {
					t.Fatalf("transitive component/edge lost: %+v", tree)
				}
				meta, err := parsePomVersionMeta(strings.NewReader(header + `<metadata><versioning><snapshotVersions><snapshotVersion><extension>pom</extension><value>1-20261220.100000-1</value></snapshotVersion></snapshotVersions></versioning></metadata>`))
				if err != nil || meta.getPomVersionSnapshotSuffix() != "1-20261220.100000-1" {
					t.Fatalf("metadata=%+v err=%v", meta, err)
				}
			})
		}
	}
}

func TestMavenXMLCharsetDecodesLatin1AndRejectsUnknown(t *testing.T) {
	data := []byte(`<?xml version="1.0" encoding="ISO-8859-1"?><project><groupId>fixture</groupId><artifactId>caf`)
	data = append(data, 0xe9)
	data = append(data, []byte(`</artifactId><version>1</version></project>`)...)
	p, err := parseUnresolvedPom(data)
	if err != nil || p.Project.ArtifactID != "café" {
		t.Fatalf("POM=%+v err=%v", p, err)
	}
	if _, err := parseUnresolvedPom([]byte(`<?xml version="1.0" encoding="unsupported-encoding"?><project/>`)); err == nil {
		t.Fatal("unsupported charset accepted")
	}
}
