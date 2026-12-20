package model

// VersionSourceResolved and VersionSourceUnresolved identify final native graph
// resolution. Endpoint auditing must preserve selections and explicit failures.
const (
	VersionSourceResolved   = "resolved"
	VersionSourceUnresolved = "unresolved"
)

type Component struct {
	MavenType       string `json:"maven_type,omitempty"`
	MavenClassifier string `json:"maven_classifier,omitempty"`
	DeclaredVersion string `json:"declared_version,omitempty"`
	VersionSource   string `json:"version_source,omitempty"`
	CompName        string `json:"comp_name"`
	CompVersion     string `json:"comp_version"`
	EcoRepo
}

type EcoRepo struct {
	Ecosystem  string `json:"ecosystem"`
	Repository string `json:"repository"`
}
