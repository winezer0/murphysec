package module

import (
	"os"
	"strconv"
	"strings"

	"github.com/repeale/fp-go"
	"github.com/samber/lo"
	"github.com/winezer0/murphysec/v3/model"
	"github.com/winezer0/murphysec/v3/module/arkts"
	"github.com/winezer0/murphysec/v3/module/bundler"
	"github.com/winezer0/murphysec/v3/module/cargo"
	"github.com/winezer0/murphysec/v3/module/cocoapods"
	"github.com/winezer0/murphysec/v3/module/composer"
	"github.com/winezer0/murphysec/v3/module/conan"
	"github.com/winezer0/murphysec/v3/module/go_mod"
	"github.com/winezer0/murphysec/v3/module/gradle"
	"github.com/winezer0/murphysec/v3/module/ivy"
	"github.com/winezer0/murphysec/v3/module/luarocks"
	"github.com/winezer0/murphysec/v3/module/maven"
	"github.com/winezer0/murphysec/v3/module/npm"
	"github.com/winezer0/murphysec/v3/module/nuget"
	"github.com/winezer0/murphysec/v3/module/perl"
	"github.com/winezer0/murphysec/v3/module/pnpm"
	"github.com/winezer0/murphysec/v3/module/poetry"
	"github.com/winezer0/murphysec/v3/module/pubspec"
	"github.com/winezer0/murphysec/v3/module/python"
	"github.com/winezer0/murphysec/v3/module/rebar3"
	"github.com/winezer0/murphysec/v3/module/renv"
	"github.com/winezer0/murphysec/v3/module/sbt"
	"github.com/winezer0/murphysec/v3/module/yarn"
	"github.com/winezer0/murphysec/v3/utils"
)

var Inspectors []model.Inspector

func GetSupportedModuleList() (r []string) {
	r = lo.Uniq(fp.Map(model.Inspector.String)(Inspectors))
	return
}

func init() {
	Inspectors = append(Inspectors, arkts.Inspector{})
	Inspectors = append(Inspectors, bundler.Inspector{})
	Inspectors = append(Inspectors, cargo.Inspector{})
	Inspectors = append(Inspectors, cocoapods.Inspector{})
	Inspectors = append(Inspectors, composer.Inspector{})
	Inspectors = append(Inspectors, conan.Inspector{})
	Inspectors = append(Inspectors, go_mod.Inspector{})
	if enableScan("MAVEN") {
		Inspectors = append(Inspectors, maven.Inspector{})
	}
	if enableScan("GRADLE") {
		Inspectors = append(Inspectors, gradle.Inspector{})
	}
	Inspectors = append(Inspectors, ivy.Inspector{})
	Inspectors = append(Inspectors, npm.Inspector{})
	Inspectors = append(Inspectors, nuget.Inspector{})
	Inspectors = append(Inspectors, perl.Inspector{})
	Inspectors = append(Inspectors, pnpm.Inspector{})
	Inspectors = append(Inspectors, poetry.Inspector{})
	Inspectors = append(Inspectors, python.Inspector{})
	Inspectors = append(Inspectors, rebar3.Inspector{})
	Inspectors = append(Inspectors, renv.Inspector{})
	Inspectors = append(Inspectors, sbt.Inspector{})
	Inspectors = append(Inspectors, yarn.Inspector{})
	Inspectors = append(Inspectors, luarocks.Inspector{})
	Inspectors = append(Inspectors, pubspec.Inspector{})

	var enabled = fp.Pipe6(os.Getenv, utils.SplitBy(","), fp.Map(strings.TrimSpace), fp.Filter(lo.IsNotEmpty[string]), fp.Map(strings.ToLower), utils.ToSet[string])("MPS_ENABLED_INSPECTORS")
	if len(enabled) > 0 {
		Inspectors = fp.Filter(fp.Pipe3(model.Inspector.String, strings.ToLower, utils.InSet(enabled)))(Inspectors)
	}
}

func enableScan(name string) bool {
	return !boolEnv("DO_NOT_SCAN_" + strings.ToUpper(name))
}

func boolEnv(name string) bool {
	b, _ := strconv.ParseBool(os.Getenv(name))
	return b
}
