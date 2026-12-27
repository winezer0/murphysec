package main

import (
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

func TestNormalizeGeneratedRules(t *testing.T) {
	rule := "func rule() (localctx int) {\nerrorExit:\n\treturn localctx" + anchor + "\n}\n"
	input := "package fixture\n" + rule
	got, err := normalize(input)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, anchor) || !strings.Contains(got, "\tgoto errorExit\nerrorExit:\n") {
		t.Fatalf("label anchor was not relocated: %s", got)
	}
	if _, err := parser.ParseFile(token.NewFileSet(), "generated.go", got, 0); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{got, got + rule} {
		normalized, err := normalize(source)
		if err != nil {
			t.Fatal(err)
		}
		again, err := normalize(normalized)
		if err != nil || again != normalized {
			t.Fatalf("normalization must be idempotent: %v", err)
		}
	}
	crlf, err := normalize(strings.ReplaceAll(input, "\n", "\r\n"))
	if err != nil || crlf != got {
		t.Fatalf("Windows checkouts must produce the same output: %v", err)
	}
	if _, err := normalize(strings.Replace(input, "\treturn localctx", "\treturn 1", 1)); err == nil {
		t.Fatal("unexpected generator output must fail without rewriting it")
	}
}
