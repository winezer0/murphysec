package scanerr

import (
	"context"
	list "github.com/bahlo/generic-list-go"
	"github.com/winezer0/scago/inventory"
)

type Param struct {
	Evidence    []inventory.Reference `json:"evidence,omitempty"`
	Information bool                  `json:"information,omitempty"`
	// Attached indicates model diagnostics retained on the native dependency graph.
	Attached          bool     `json:"-"`
	Code              string   `json:"code,omitempty"`
	POM               string   `json:"pom,omitempty"`
	Profile           string   `json:"profile,omitempty"`
	UnknownConditions []string `json:"unknown_conditions,omitempty"`
	// DependencyID links a component diagnostic to its scan-local node. Empty means task-level.
	DependencyID string `json:"dependency_id,omitempty"`
	Kind         string `json:"kind"`
	Content      string `json:"content"`
}

// Diagnostic maps the native warning once for SDK and CLI inventory exports.
func (warning Param) Diagnostic() inventory.Diagnostic {
	diagnostic := inventory.Diagnostic{Code: warning.Kind, Message: warning.Content, Category: inventory.DiagnosticCoverage, CoverageImpact: inventory.CoverageIncomplete, ComponentRef: warning.DependencyID, POM: warning.POM, Profile: warning.Profile, UnknownConditions: warning.UnknownConditions}
	diagnostic.Evidence = warning.Evidence
	if warning.Information {
		diagnostic.Category = inventory.DiagnosticPolicy
		diagnostic.CoverageImpact = inventory.CoverageNone
		diagnostic.Severity = inventory.DiagnosticSeverityInfo
	}
	if warning.Code != "" {
		diagnostic.Code = warning.Code
	}
	if warning.Kind == inventory.DiagnosticBuildDisabled {
		diagnostic.Category, diagnostic.CoverageImpact = inventory.DiagnosticPolicy, inventory.CoverageNone
	}
	return diagnostic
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
const KindBuildDisabled = inventory.DiagnosticBuildDisabled
const KindBuildRequirementUnmet = "build_requirement_unmet"
const KindMavenTimeout = "mvn_timeout_killed"
const KindMavenProfileResolution = "mvn_profile_resolution"
const KindMavenProfileActivationUnknown = inventory.DiagnosticProfileActivationUnknown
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
const KindDiscoveryDepthLimit = "discovery_depth_limit"
const KindDiscoveryReadFailed = "discovery_read_failed"
const KindNpmManifestOnly = "npm_manifest_only"
const KindYarnManifestMissing = "yarn_manifest_missing"
const KindPythonResolutionDegraded = "python_resolution_degraded"

// KindGoModExcludeHit 表示一条 require 的版本同时被 go.mod 的 exclude 排除。
//
// 这种 go.mod 通常没有 tidy 过。静态解析不重算 MVS，无法给出应当替代的版本，
// 只能把组件按原样保留并告警：删掉组件会让它的漏洞一起消失。
const KindGoModExcludeHit = "go_mod_exclude_hit"

const KindDependencyVersionUnresolved = "dependency_version_unresolved"
const DependencyVersionUndetermined = "actual dependency version is undetermined: "
