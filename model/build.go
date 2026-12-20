package model

import "fmt"

// BuildMode controls external dependency tools independently of metadata networking.
// The zero value selects Auto; Off never permits an external build command.
type BuildMode string

const (
	BuildOff         BuildMode = "off"
	BuildAuto        BuildMode = "auto"
	BuildOn          BuildMode = "on"
	invalidBuildMode           = "invalid build mode %q (expected off, auto, or on)"
)

// String returns the effective mode, including the auto default.
func (m BuildMode) String() string {
	if m == "" {
		return string(BuildAuto)
	}
	return string(m)
}

// Validate rejects invalid modes while permitting the default zero value.
func (m BuildMode) Validate() error {
	switch m {
	case "", BuildOff, BuildAuto, BuildOn:
		return nil
	default:
		return fmt.Errorf(invalidBuildMode, m)
	}
}

// Set parses a CLI mode. Explicit empty values are invalid.
func (m *BuildMode) Set(value string) error {
	next := BuildMode(value)
	if value == "" {
		return fmt.Errorf(invalidBuildMode, value)
	}
	if err := next.Validate(); err != nil {
		return err
	}
	*m = next
	return nil
}

// Type describes the value accepted by the CLI flag.
func (*BuildMode) Type() string { return "build-mode" }
