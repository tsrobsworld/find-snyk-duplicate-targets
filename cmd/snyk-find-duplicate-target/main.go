package main

import (
	"fmt"
	"os"

	"github.com/tsrobsworld/snyk-find-duplicate-target/internal/cli"
)

func main() {
	if err := cli.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
