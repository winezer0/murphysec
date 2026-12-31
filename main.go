package main

import (
	"fmt"
	"github.com/winezer0/murphysec/v4/cmd/murphy"
	"github.com/winezer0/murphysec/v4/infra/exitcode"
	"os"
)

func main() {
	if e := murphy.Execute(); e != nil {
		fmt.Fprintln(os.Stderr, e.Error())
		if exitcode.Get() != 0 {
			exitcode.Exit()
		}
		os.Exit(1)
	}
	exitcode.Exit()
}
