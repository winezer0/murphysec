package inspector

import (
	"context"
	"strings"

	"github.com/winezer0/murphysec/v3/internal/versionaudit"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/scanerr"
)

const unresolvedFactKind = "dependency_version_unresolved"

// normalizeFacts preserves the collected tree without registry lookups or
// inferred releases. It is iterative so deep input cannot exhaust the stack.
func normalizeFacts(ctx context.Context, task *model.ScanTask) error {
	var pending []*model.DependencyItem
	for i := range task.Modules {
		for j := range task.Modules[i].Dependencies {
			n := &task.Modules[i].Dependencies[j]
			if isGoModuleRoot(task.Modules[i], j, *n) {
				for k := range n.Dependencies {
					pending = append(pending, &n.Dependencies[k])
				}
				continue
			}
			pending = append(pending, n)
		}
	}
	for len(pending) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		n := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if versionaudit.IsConstraint(n.CompVersion) || strings.ContainsAny(n.CompVersion, "${}\t\r\n") {
			if n.DeclaredVersion == "" {
				n.DeclaredVersion = n.CompVersion
			}
			n.CompVersion = ""
		}
		if n.CompVersion == "" {
			n.VersionSource = model.VersionSourceUnresolved
			scanerr.Add(ctx, scanerr.Param{Kind: unresolvedFactKind, Content: "dependency has no concrete version: " + n.CompName})
		} else if n.VersionSource == "" {
			n.VersionSource = string(versionaudit.Actual)
		}
		for i := range n.Dependencies {
			pending = append(pending, &n.Dependencies[i])
		}
	}
	return ctx.Err()
}
