package inspector

import (
	"context"
	"fmt"
	"github.com/winezer0/murphysec/v4/model"
	"os"
	"path/filepath"
)

type dirScanner struct {
	inspectors  []model.Inspector
	scannedDirs []dirScanItem
	root        string
	readDir     func(string) ([]os.DirEntry, error)
	depthLimit  discoveryIssue
	readFailure discoveryIssue
}

type discoveryIssue struct {
	count int
	first string
}

func (d *dirScanner) record(issue *discoveryIssue, path string) {
	issue.count++
	if issue.count == 1 {
		rel, err := filepath.Rel(d.root, path)
		if err != nil {
			rel = filepath.Base(path)
		}
		issue.first = filepath.ToSlash(rel)
	}
}

type dirScanItem struct {
	path      string
	inspector model.Inspector
}

func (d *dirScanItem) String() string {
	return fmt.Sprintf("%s - %s", d.inspector, d.path)
}

func (d *dirScanner) scan(ctx context.Context) {
	if d.readDir == nil {
		d.readDir = os.ReadDir
	}
	d._r(ctx, 0, d.root, map[model.Inspector]unit{})
}

func (d *dirScanner) _r(ctx context.Context, depth int, p string, usedInspector map[model.Inspector]unit) {
	if depth > 16 {
		d.record(&d.depthLimit, p)
		return
	}
	entries, e := d.readDir(p)
	if e != nil {
		d.record(&d.readFailure, p)
		return
	}

	for _, it := range d.inspectors {
		_, used := usedInspector[it]
		if used {
			if !it.SupportFeature(model.InspectorFeatureAllowNested) {
				continue
			}

			if it.CheckDir(ctx, p) {
				d.scannedDirs = append(d.scannedDirs, dirScanItem{
					path:      p,
					inspector: it,
				})
			}
		} else {
			if it.CheckDir(ctx, p) {
				usedInspector[it] = unit{}
				// Clear the used flag of the first time using
				//goland:noinspection ALL
				defer delete(usedInspector, it)
				d.scannedDirs = append(d.scannedDirs, dirScanItem{
					path:      p,
					inspector: it,
				})
			}
		}
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		entryName := entry.Name()
		if dirShouldIgnore(entryName) {
			continue
		}
		d._r(ctx, depth+1, filepath.Join(p, entryName), usedInspector)
	}
}
