package model

const (
	PackagingBasisPOM         = "pom-configuration"
	PackagingConfigured       = "configured"
	PackagingExpectedIncluded = "expected-included"
	PackagingExpectedExcluded = "expected-excluded"
	PackagingNotEmbedded      = "not-embedded"
	PackagingUnknown          = "unknown"
	PackagingSkipped          = "skipped"
	MavenPackagingAnnotation  = "Maven packaging assessment: "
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
	Dependencies []MavenPackagingDependency `json:"dependencies,omitempty"`
}

// MavenPackagingDependency is a configuration-based estimate for a component.
type MavenPackagingDependency struct {
	Component Component `json:"component"`
	State     string    `json:"state"`
}
