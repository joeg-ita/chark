// Command chark-load asks a test server for many scans and says how long they take. Do not use
// it on a server in production: it creates projects and fills the queue.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"time"

	"github.com/joeg-ita/chark/internal/client"
	"github.com/joeg-ita/chark/internal/loadtest"
	"github.com/joeg-ita/chark/pkg/api"
)

func main() {
	o := loadtest.Options{Prefix: "load", Poll: 200 * time.Millisecond}
	server := flag.String("server", "http://127.0.0.1:8080", "address of a test server")
	user := flag.String("user", "root", "a system-admin; the password is in CHARK_LOAD_PASSWORD")
	flag.IntVar(&o.Projects, "projects", 4, "projects")
	flag.IntVar(&o.Targets, "targets", 10, "targets of each project")
	flag.IntVar(&o.Scans, "scans", 100, "scans in all")
	flag.IntVar(&o.Waiting, "waiting", 8, "scans asked for at once")
	flag.Parse()
	o.Files = flag.Args()
	if err := run(*server, *user, o); err != nil {
		fmt.Fprintln(os.Stderr, "chark-load:", err)
		os.Exit(1)
	}
}

func run(server, user string, o loadtest.Options) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	cl, err := client.New(server, "")
	if err != nil {
		return err
	}
	var s api.LoginResponse
	if err := cl.Do(ctx, "POST", client.Path("auth", "login"), api.LoginRequest{Username: user, Password: os.Getenv("CHARK_LOAD_PASSWORD")}, &s); err != nil {
		return err
	}
	if cl, err = client.New(server, s.Token); err != nil {
		return err
	}
	r, err := loadtest.Run(ctx, cl, o)
	if r != nil && len(r.Results) > 0 {
		if werr := r.Write(os.Stdout); err == nil {
			err = werr
		}
	}
	return err
}
