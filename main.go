package main

import (
	"fmt"
	"github.com/winezer0/murphysec/cmd/murphy"
	"github.com/winezer0/murphysec/infra/exitcode"
	"os"
)

func main() {
	if e := murphy.Execute(); e != nil {
		fmt.Fprintln(os.Stderr, e.Error())
		os.Exit(1)
	}
	exitcode.Exit()
}
