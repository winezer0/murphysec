package inspector

import (
	_ "embed"
	"github.com/winezer0/murphysec/infra/predata"
	"github.com/winezer0/murphysec/utils"
	"path/filepath"
)

//go:embed auto_scan_ignore
var _dirIgnoreText string
var ignoredDirMap = predata.StringsToMapBool(predata.ParseString(_dirIgnoreText))

func dirShouldIgnore(name string) bool {
	return utils.HasHiddenFilePrefix(name) || ignoredDirMap[name] || ignoredDirMap[filepath.Base(name)]
}

type unit = struct{}
