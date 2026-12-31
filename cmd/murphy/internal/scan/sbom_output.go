package scan

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"github.com/samber/lo"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/inspector"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/sca"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/scago/inventory"
	"io"
	"os"
)

func (o *outputOptions) print(ctx context.Context, native *sca.Result) (err error) {
	task := native.Task
	if task == nil {
		task = &model.ScanTask{ProjectPath: native.ProjectPath, Modules: native.Modules}
	}
	// Apply the output filters before the tree is flattened, so a filtered
	// package is absent from both the component list and the relationships.
	if !o.format.IsInventory() {
		o.filters.apply(task.Modules)
	}
	for i := range task.Modules {
		for j := range task.Modules[i].Dependencies {
			task.Modules[i].Dependencies[j].Postprocess()
		}
	}
	var logger = logctx.Use(ctx)
	_ = logger.Sync()
	if o.path == "" {
		return errors.New("SBOM output path must not be empty")
	}
	var writer io.Writer
	if o.path == "-" {
		writer = os.Stdout
	} else {
		f, e := os.OpenFile(o.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		if e != nil {
			return e
		}
		writer = f
		defer func() {
			err = errors.Join(err, f.Close())
		}()
	}
	var bufioWriter = bufio.NewWriter(writer)
	defer func() {
		err = errors.Join(err, bufioWriter.Flush())
	}()

	if o.format.IsInventory() {
		// The SDK owns diagnostic attribution and aggregation for both entry points.
		result := *native
		result.ProjectPath, result.Modules = task.ProjectPath, task.Modules
		published, e := result.InventoryResult()
		if e != nil {
			return e
		}
		published, e = published.ForScope(inventory.Scope{ExcludeDev: o.filters.excludeDevDeps, DirectOnly: o.filters.directOnlyDeps})
		if e != nil {
			return e
		}
		var data []byte
		if o.format.String() == inventory.FormatResultJSON {
			data, e = json.Marshal(published)
		} else {
			document := published.Document
			document.Diagnostics = published.AllDiagnostics()
			data, e = inventory.Marshal(document)
		}
		if e != nil {
			return e
		}
		_, e = bufioWriter.Write(data)
		return e
	}
	// SPDX 2.3. Unlike the msdx format it carries a purl per package, which is
	// what lets osv-scanner (and any other SBOM consumer) identify the package
	// instead of treating it as unscannable.
	if o.format.IsSPDX() {
		_, e := bufioWriter.Write(inspector.BuildSpdxWithNotes(task, scanWarningDetails(ctx)))
		return e
	}

	var enc = json.NewEncoder(bufioWriter)
	enc.SetIndent("", "    ")
	if task.Modules == nil {
		task.Modules = make([]model.Module, 0)
	}
	return enc.Encode(map[string]any{
		"modules":             task.Modules,
		"scan_warnings_codes": scanWarningCodes(ctx),
	})
}

// scanWarningCodes returns the distinct degradation reasons recorded during the
// scan, e.g. "mvn_not_found". They belong in every SBOM format: a consumer that
// cannot tell a degraded graph from a complete one will trust an incomplete
// dependency list.
func scanWarningCodes(ctx context.Context) []string {
	var codes []string
	for _, item := range scanerr.GetAll(ctx) {
		if !item.Information {
			codes = append(codes, item.Kind)
		}
	}
	return lo.Uniq(codes)
}

func scanWarningDetails(ctx context.Context) []string {
	var details []string
	for _, item := range scanerr.GetAll(ctx) {
		if item.Information {
			continue
		}
		message := item.Kind
		if item.Content != "" {
			message += ": " + item.Content
		}
		details = append(details, message)
	}
	return lo.Uniq(details)
}
