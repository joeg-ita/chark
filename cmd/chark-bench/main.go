// Command chark-bench prepares and scores the comparison of the tools that find cryptography.
// See benchmark/README.md. It is not part of the releases.
package main

import (
	"context"
	"os"
	"os/signal"
	"time"

	"github.com/joeg-ita/chark/internal/benchmark"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit((&benchmark.CLI{Stdout: os.Stdout, Stderr: os.Stderr, Now: time.Now, GitHub: "https://api.github.com", Pause: 7 * time.Second, Fetch: benchmark.Fetch}).Run(ctx, os.Args[1:]))
}
