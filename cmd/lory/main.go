package main

import (
	"os"

	"github.com/Lorikeet-Security/lory-cli/apps/cli/cmd"
)

func main() {
	if code := cmd.Execute(os.Args[1:]); code != 0 {
		os.Exit(code)
	}
}
