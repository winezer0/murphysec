package model

const (
	PackagingBasisPOM          = "pom-configuration"
	PackagingConfigured        = "configured"
	PackagingExpectedIncluded  = "expected-included"
	PackagingExpectedExcluded  = "expected-excluded"
	PackagingNotEmbedded       = "not-embedded"
	PackagingUnknown           = "unknown"
	PackagingSkipped           = "skipped"
	MavenPackagingAnnotation   = "Maven packaging assessment: "
	PackagingParameterExplicit = "explicit-configuration"
	PackagingParameterDefault  = "verified-default"
	PackagingParameterLegacy   = "verified-legacy-behavior"
	PackagingParameterUnknown  = "unknown"
)

// MavenPackaging describes static configuration evidence, never actual archive
// contents. It does not change the dependency inventory or vulnerability scope.
type MavenPackaging struct {
	Basis     string               `json:"basis"`
	Packaging string               `json:"packaging"`
	Plans     []MavenPackagingPlan `json:"plans"`
	Notes     []string             `json:"notes,omitempty"`
}

// MavenPackagingPlan represents one configured packaging execution. Decisions
// reference components rather than changing graph identities or dependency edges.
type MavenPackagingPlan struct {
	Plugin       string                     `json:"plugin"`
	Version      string                     `json:"version,omitempty"`
	Goal         string                     `json:"goal,omitempty"`
	Classifier   string                     `json:"classifier,omitempty"`
	State        string                     `json:"state"`
	Notes        []string                   `json:"notes,omitempty"`
	Parameters   []MavenPackagingParameter  `json:"parameters,omitempty"`
	Dependencies []MavenPackagingDependency `json:"dependencies,omitempty"`
}

// MavenPackagingParameter records a resolved configuration value and the rule
// used to interpret it. Nil ConfiguredValue means omitted; an empty Value means
// unknown. It is evidence about a parameter, not proof of archive contents.
type MavenPackagingParameter struct {
	Name            string  `json:"name"`
	ConfiguredValue *string `json:"configured_value,omitempty"`
	Value           string  `json:"value,omitempty"`
	Source          string  `json:"source"`
	Rule            string  `json:"rule,omitempty"`
	Reference       string  `json:"reference,omitempty"`
}

// MavenPackagingDependency is a configuration-based estimate for a component.
type MavenPackagingDependency struct {
	Component Component `json:"component"`
	State     string    `json:"state"`
}
