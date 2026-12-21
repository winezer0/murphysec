package scanerr

import (
	"context"
	list "github.com/bahlo/generic-list-go"
)

type Param struct {
	// DependencyID links a component diagnostic to its scan-local node. Empty means task-level.
	DependencyID string `json:"dependency_id,omitempty"`
	Kind         string `json:"kind"`
	Content      string `json:"content"`
}

type ctxKeyType string

var key = ctxKeyType("scanErrorCtxKey")

func WithCtx(ctx context.Context) context.Context {
	return context.WithValue(ctx, key, list.New[Param]())
}

func Add(ctx context.Context, e Param) {
	if l, ok := ctx.Value(key).(*list.List[Param]); ok {
		l.PushBack(e)
	}
}

func GetAll(ctx context.Context) []Param {
	l, ok := ctx.Value(key).(*list.List[Param])
	if !ok {
		return make([]Param, 0)
	}
	var rs = make([]Param, 0, l.Len())
	var f = l.Front()
	for f != nil {
		rs = append(rs, f.Value)
		f = f.Next()
	}
	return rs
}

const KindMavenNotFound = "mvn_not_found"
const KindMavenFailed = "mvn_failed"
const KindBuildDisabled = "build_disabled"
const KindBuildRequirementUnmet = "build_requirement_unmet"
const KindMavenTimeout = "mvn_timeout_killed"
const KindMavenProfileResolution = "mvn_profile_resolution"
const KindMavenProfileActivationUnknown = "mvn_profile_activation_unknown"
const KindMavenVersionResolution = "mvn_version_resolution"
const KindMavenSettingsResolution = "mvn_settings_resolution"
const KindMavenSettingsUnsupported = "mvn_settings_unsupported"
const KindMavenSemanticsUnknown = "mvn_semantics_unknown"
const KindMavenModelUnsupported = "mvn_model_unsupported"
const KindMavenDependencyCycle = "mvn_dependency_cycle"
const KindConanNotFound = "conan_not_found"
const KindConanFailed = "conan_failed"
const KindDotnetNotFound = "dotnet_not_found"
const KindNugetFailed = "nuget_failed"
const KindInspectorFailed = "inspector_failed"
const KindNpmManifestOnly = "npm_manifest_only"
const KindYarnManifestMissing = "yarn_manifest_missing"
const KindPythonResolutionDegraded = "python_resolution_degraded"

// KindGoModExcludeHit 表示一条 require 的版本同时被 go.mod 的 exclude 排除。
//
// 这种 go.mod 通常没有 tidy 过。静态解析不重算 MVS，无法给出应当替代的版本，
// 只能把组件按原样保留并告警：删掉组件会让它的漏洞一起消失。
const KindGoModExcludeHit = "go_mod_exclude_hit"

const KindDependencyVersionUnresolved = "dependency_version_unresolved"
const DependencyVersionUndetermined = "actual dependency version is undetermined; declaration retained: "
