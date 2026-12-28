package pnpm

import (
	"context"
	"errors"
	"fmt"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/module/pnpm/shared"
	"github.com/winezer0/scago/inventory"
	"github.com/winezer0/scago/npmsource"
	"gopkg.in/yaml.v3"
	"path/filepath"
)

// resolvePackageSources runs once per lockfile. Source declarations and effective
// identities stay separate, with archive caching and identity rules owned by scago.
func resolvePackageSources(ctx context.Context, dir string, data []byte, result *processDirResult) {
	var lock struct {
		Packages map[string]struct {
			Name    string
			Version string
		}
	}
	if err := yaml.Unmarshal(data, &lock); err != nil {
		result.e = fmt.Errorf("read local package metadata: %w", err)
		return
	}
	root, _ := ctx.Value(model.BasePathKey).(string)
	if root == "" {
		root = dir
	}
	base, err := filepath.Rel(root, dir)
	if err != nil {
		base = ".."
	}
	resolver := npmsource.NewResolver(root, filepath.ToSlash(base))
	var pending []*model.DependencyItem
	for i := range result.trees {
		for j := range result.trees[i].Dependencies {
			pending = append(pending, &result.trees[i].Dependencies[j])
		}
	}
	for len(pending) > 0 {
		n := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		for i := range n.Dependencies {
			pending = append(pending, &n.Dependencies[i])
		}
		source := n.DeclaredVersion
		if !npmsource.IsSource(source) {
			source = n.CompVersion
		}
		if !npmsource.IsSource(source) {
			continue
		}
		n.DeclaredVersion = source
		n.PackageSource = source
		n.VersionSource = model.VersionSourceUnresolved
		n.CompVersion = ""
		key := n.CompName + "@" + source
		var locked npmsource.Metadata
		foundSnapshot := false
		for _, k := range []string{key, "/" + key, source, "/" + source, "/" + n.CompName + "/" + source} {
			meta, found := lock.Packages[k]
			if found {
				foundSnapshot = true
				locked = npmsource.Metadata{Name: meta.Name, Version: meta.Version}
				break
			}
		}
		if !foundSnapshot && len(n.Diagnostics) == 0 {
			n.Diagnostics = append(n.Diagnostics, inventory.Diagnostic{Code: shared.DiagnosticSnapshotMissing, Message: "package source has no locked dependency snapshot: " + key, Ecosystem: "npm", Category: inventory.DiagnosticCoverage, CoverageImpact: inventory.CoverageIncomplete})
		}
		id, err := resolver.Resolve(ctx, n.CompName, source, locked)
		if err == nil {
			n.CompName, n.CompVersion, n.VersionSource = id.Name, id.Version, id.VersionSource
			continue
		}
		code := npmsource.DiagnosticUnresolved
		if errors.Is(err, npmsource.ErrIdentityConflict) {
			code = npmsource.DiagnosticConflict
		}
		n.Diagnostics = append(n.Diagnostics, inventory.Diagnostic{Code: code, Message: fmt.Sprintf("package source %q metadata unavailable: %v", source, err), Ecosystem: "npm", Category: inventory.DiagnosticCoverage, CoverageImpact: inventory.CoverageIncomplete})
	}
}
