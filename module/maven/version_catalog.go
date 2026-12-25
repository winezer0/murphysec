package maven

import (
	"bytes"
	"context"
	"encoding/xml"
	"path"
	"strings"
)

type versionCatalog struct {
	versions []string
	valid    bool
}

// availableVersions is scoped to this graph and its repository contexts. It
// uses native remotes so mirrors, credentials, proxies and bounds stay shared
// with POM lookup, rather than using the endpoint-audit registry defaults.
func (m *versionSelector) availableVersions(identity dependencyIdentity, requirements []versionRequirement) []string {
	versions := []string{}
	available := false
	coordinate := Coordinate{GroupId: identity.group, ArtifactId: identity.artifact}
	for candidate := range m.resolver.fetcher.projects {
		if candidate.Name() == coordinate.Name() && candidate.Complete() {
			versions = append(versions, candidate.Version)
			available = true
		}
	}
	for _, requirement := range requirements {
		key := cacheKey(requirement.ctx, coordinate)
		catalog, ok := m.catalogs[key]
		if !ok {
			catalog = m.readVersionCatalog(requirement.ctx, coordinate)
			if m.ctx.Err() == nil {
				m.catalogs[key] = catalog
			}
		}
		available = available || catalog.valid
		versions = append(versions, catalog.versions...)
	}
	if !available {
		return nil
	}
	return versions
}

func (m *versionSelector) readVersionCatalog(ctx context.Context, coordinate Coordinate) versionCatalog {
	ctx = m.resolver.fetcher.repositoryContext(ctx)
	var catalog versionCatalog
	base := path.Join(strings.ReplaceAll(coordinate.GroupId, ".", "/"), coordinate.ArtifactId)
	for _, source := range m.resolver.fetcher.repositorySources(ctx, coordinate, true) {
		if source.auditFallback && catalog.valid {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		files := []string{"maven-metadata.xml"}
		if local, ok := source.remote.(*localRemote); ok {
			files = local.catalogFiles(base)
		}
		for _, file := range files {
			data, err := source.remote.GetPath(ctx, path.Join(base, file))
			if err != nil || len(data) > httpRemoteMaxBody {
				continue
			}
			versions, valid := parseVersionCatalog(data)
			catalog.valid = catalog.valid || valid
			catalog.versions = append(catalog.versions, source.allowedVersions(versions)...)
		}
	}
	return catalog
}

func parseVersionCatalog(data []byte) ([]string, bool) {
	var document struct {
		XMLName    xml.Name `xml:"metadata"`
		Versioning *struct {
			Versions *struct {
				Version []string `xml:"version"`
			} `xml:"versions"`
		} `xml:"versioning"`
	}
	decoder := xml.NewDecoder(bytes.NewReader(data))
	decoder.CharsetReader = pomCharsetReader
	if decoder.Decode(&document) != nil || document.Versioning == nil || document.Versioning.Versions == nil {
		return nil, false
	}
	return document.Versioning.Versions.Version, true
}
