package inspector

import (
	_ "embed"
	"github.com/winezer0/murphysec/v4/infra/predata"
	"github.com/winezer0/murphysec/v4/utils"
	"path/filepath"
)

//go:embed auto_scan_ignore
var _dirIgnoreText string
var ignoredDirMap = predata.StringsToMapBool(predata.ParseString(_dirIgnoreText))

func dirShouldIgnore(name string) bool {
	return utils.HasHiddenFilePrefix(name) || ignoredDirMap[name] || ignoredDirMap[filepath.Base(name)]
}

type unit = struct{}
