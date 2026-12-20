package scan

import (
	"bufio"
	"context"
	"encoding/json"
	"github.com/repeale/fp-go"
	"github.com/samber/lo"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/inspector"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/scanerr"
	"github.com/winezer0/murphysec/v3/utils/must"
	"io"
	"os"
)

func doSBOMOnlyPrint(ctx context.Context, task *model.ScanTask) {
	// Apply the output filters before the tree is flattened, so a filtered
	// package is absent from both the component list and the relationships.
	filterModulesForSBOM(task.Modules)
	for i := range task.Modules {
		for j := range task.Modules[i].Dependencies {
			task.Modules[i].Dependencies[j].Postprocess()
		}
	}
	var logger = logctx.Use(ctx)
	_ = logger.Sync()
	if sbomOutputConfig == "" {
		panic("sbomOutputConfig == \"\"")
	}
	var writer io.Writer
	if sbomOutputConfig == "-" {
		writer = os.Stdout
	} else {
		f, e := os.OpenFile(sbomOutputConfig, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		if e != nil {
			panic(e)
		}
		writer = f
		defer func() {
			var e = f.Close()
			if e != nil {
				panic(e)
			}
		}()
	}
	var bufioWriter = bufio.NewWriter(writer)
	defer func() {
		must.M(bufioWriter.Flush())
	}()

	// SPDX 2.3. Unlike the msdx format it carries a purl per package, which is
	// what lets osv-scanner (and any other SBOM consumer) identify the package
	// instead of treating it as unscannable.
	if sbomOutputType.IsSPDX() {
		_, e := bufioWriter.Write(inspector.BuildSpdxWithNotes(task, scanWarningDetails(ctx)))
		must.M(e)
		return
	}

	var enc = json.NewEncoder(bufioWriter)
	enc.SetIndent("", "    ")
	if task.Modules == nil {
		task.Modules = make([]model.Module, 0)
	}
	must.M(enc.Encode(map[string]any{
		"modules":             task.Modules,
		"scan_warnings_codes": scanWarningCodes(ctx),
	}))
}

// scanWarningCodes returns the distinct degradation reasons recorded during the
// scan, e.g. "mvn_not_found". They belong in every SBOM format: a consumer that
// cannot tell a degraded graph from a complete one will trust an incomplete
// dependency list.
func scanWarningCodes(ctx context.Context) []string {
	return lo.Uniq(fp.Map(func(it scanerr.Param) string { return it.Kind })(scanerr.GetAll(ctx)))
}

func scanWarningDetails(ctx context.Context) []string {
	return lo.Uniq(fp.Map(func(it scanerr.Param) string {
		if it.Kind != scanerr.KindInspectorFailed || it.Content == "" {
			return it.Kind
		}
		return it.Kind + ": " + it.Content
	})(scanerr.GetAll(ctx)))
}
