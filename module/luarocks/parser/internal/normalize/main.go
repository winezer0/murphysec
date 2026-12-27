// Command normalize removes ANTLR 4.13.1's unreachable Go label anchors.
package main

import (
	"fmt"
	"os"
	"strings"
)

const anchor = "\n\tgoto errorExit // Trick to prevent compiler error if the label is not used"
const label = "\nerrorExit:\n"

func normalize(source string) (string, error) {
	source = strings.ReplaceAll(source, "\r\n", "\n")
	// Generated top-level functions end at an unindented brace. Process each
	// independently so partially normalized output cannot join two rule bodies.
	blocks := strings.Split(source, "\n}\n")
	for i, block := range blocks {
		if !strings.Contains(block, anchor) {
			continue
		}
		if strings.Count(block, anchor) != 1 || strings.Count(block, label) != 1 ||
			!strings.HasSuffix(block, "\n\treturn localctx"+anchor) {
			return "", fmt.Errorf("unrecognized ANTLR error-label anchor in block %d", i)
		}
		block = strings.TrimSuffix(block, anchor)
		blocks[i] = strings.Replace(block, label, "\n\tgoto errorExit"+label, 1)
	}
	return strings.Join(blocks, "\n}\n"), nil
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	normalized, err := normalize(string(data))
	if err != nil || normalized == string(data) {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	return os.WriteFile(path, []byte(normalized), info.Mode().Perm())
}

func main() {
	if err := run("lua_parser.go"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
