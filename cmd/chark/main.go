// Command chark scans codebases and artifacts and produces SBOMs, CBOMs, vulnerability and
// post-quantum readiness reports.
package main

import (
	"os"

	"github.com/joeg-ita/chark/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:]))
}
