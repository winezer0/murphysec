package parser

// After regenerating LuaParser with ANTLR 4.13.1, normalize its Go label anchors.
// The normalization preserves error recovery and keeps go vet's unreachable
// analyzer enabled for generated code as well as handwritten code.
//go:generate go run ./internal/normalize
