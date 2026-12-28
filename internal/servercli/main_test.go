package servercli

import (
	"fmt"
	"os"
	"testing"

	"github.com/joeg-ita/chark/internal/jobs"
)

// The server of the tests runs this same program for each scan.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == jobs.WorkerCommand {
		if err := jobs.Worker(os.Stdin, os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}
