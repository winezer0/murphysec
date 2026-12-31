package common

import (
	"fmt"
	"github.com/winezer0/scago/inventory"

	"github.com/spf13/pflag"
)

// Supported SBOM output formats.
//
// msdx1.1+json is murphysec's own format. It carries the full dependency
// tree, the scan strategy and the degradation warnings, but it has no purl,
// so no third-party tool can match it against a vulnerability database.
//
// spdx-json is SPDX 2.3. Each package carries a purl in externalRefs, which
// is what osv-scanner consumes when scanning an SBOM offline:
//
//	osv-scanner --offline --lockfile out.spdx.json
const (
	SBOMFormatMSDX = "msdx1.1+json"
	SBOMFormatSPDX = "spdx-json"
)

type SBOMFormatFlag struct {
	// Format is the requested local export format, independent of networking.
	Format string
}

func (t *SBOMFormatFlag) String() string {
	if t.Format == "" {
		return SBOMFormatSPDX
	}
	return t.Format
}

func (t *SBOMFormatFlag) Set(s string) error {
	switch s {
	case inventory.FormatJSON, inventory.FormatResultJSON:
		t.Format = s
	case SBOMFormatMSDX:
		t.Format = SBOMFormatMSDX
	case SBOMFormatSPDX, "spdx":
		// "spdx" is accepted as a shorthand; the document written out is
		// always the JSON serialisation.
		t.Format = SBOMFormatSPDX
	default:
		return fmt.Errorf("unsupported format: %s (supported: %s, %s, %s, %s)", s, SBOMFormatMSDX, SBOMFormatSPDX, inventory.FormatJSON, inventory.FormatResultJSON)
	}
	return nil
}

func (t *SBOMFormatFlag) Type() string {
	return "sbomFormatFlag"
}

// IsSPDX reports whether the SPDX writer should be used.
func (t *SBOMFormatFlag) IsSPDX() bool {
	return t.Format == SBOMFormatSPDX
}

// IsInventory reports shared fact and full-result output formats.
func (t *SBOMFormatFlag) IsInventory() bool {
	return t.Format == inventory.FormatJSON || t.Format == inventory.FormatResultJSON
}

var _ pflag.Value = (*SBOMFormatFlag)(nil)
