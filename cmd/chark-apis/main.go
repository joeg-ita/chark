// Command chark-apis writes again the names in internal/apicoverage/apis from the published
// packages. Uses the network. The arguments are the libraries; without any, all of them.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/joeg-ita/chark/internal/apicoverage"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "chark-apis:", err)
		os.Exit(1)
	}
}

func run(only []string) error {
	libs, err := apicoverage.Load()
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 5 * time.Minute}
	for _, l := range libs {
		if len(only) > 0 && !slices.Contains(only, l.ID) {
			continue
		}
		apis, err := l.Extract(context.Background(), client)
		if err != nil {
			return fmt.Errorf("%s: %w", l.ID, err)
		}
		if len(apis) == 0 {
			return fmt.Errorf("%s: no names", l.ID)
		}
		var b strings.Builder
		fmt.Fprintf(&b, "# The public names of %s. Written by make crypto-apis.\n", l.Package)
		for _, a := range apis {
			fmt.Fprintln(&b, a)
		}
		if err := os.WriteFile(filepath.Join("internal/apicoverage/apis", l.ID+".txt"), []byte(b.String()), 0o644); err != nil {
			return err
		}
		fmt.Println(l.ID, len(apis))
	}
	return nil
}
