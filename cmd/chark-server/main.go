// Command chark-server serves the chark API.
package main

import (
	"os"

	"github.com/joeg-ita/chark/internal/servercli"
)

func main() {
	os.Exit(servercli.Main(os.Args[1:]))
}
