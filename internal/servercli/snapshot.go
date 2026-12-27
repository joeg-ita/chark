package servercli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/joeg-ita/chark/internal/vulndb"
)

type fileArgs struct {
	run  func(path string) error
	Args struct {
		File string `positional-arg-name:"file" required:"yes"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (f *fileArgs) Execute([]string) error { return f.run(f.Args.File) }

// create writes a file that must not exist.
func create(path string, mode fs.FileMode, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	return errors.Join(err, f.Close())
}

func (c *CLI) vulnKeygen(path string) error {
	private, public, err := vulndb.GenerateKeys()
	if err != nil {
		return err
	}
	if err := create(path, 0o600, append(private, '\n')); err != nil {
		return err
	}
	if err := create(path+".pub", 0o644, append(public, '\n')); err != nil {
		return err
	}
	v, err := vulndb.NewVerifier(public)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(c.Stdout, "key %s: %s signs and must stay secret, %s.pub is for the servers that import\n", v.ID(), path, path)
	return err
}

type exportArgs struct {
	cli  *CLI
	Key  string `long:"key" value-name:"FILE" required:"yes" description:"private key, from chark-server vulndb keygen"`
	Args struct {
		File string `positional-arg-name:"file" required:"yes"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (e *exportArgs) Execute([]string) error {
	c, path := e.cli, e.Args.File
	key, err := os.ReadFile(e.Key)
	if err != nil {
		return err
	}
	signer, err := vulndb.NewSigner(key)
	if err != nil {
		return fmt.Errorf("%s: %w", e.Key, err)
	}
	_, st, err := c.open()
	if err != nil {
		return err
	}
	defer st.Close()
	tmp, err := os.CreateTemp(filepath.Dir(path), ".chark-snapshot-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	var feeds []vulndb.Feed
	var digest []byte
	err = st.ReadVulns(c.ctx, func(r vulndb.Reader) (err error) {
		feeds, digest, err = vulndb.Export(c.ctx, r, tmp, time.Now())
		return err
	})
	if err := errors.Join(err, tmp.Chmod(0o644), tmp.Close()); err != nil {
		return err
	}
	sig, err := signer.Sign(digest)
	if err != nil {
		return err
	}
	// The old signature would not match the new file.
	if err := os.Remove(path + ".sig"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if err := create(path+".sig", 0o644, append(sig, '\n')); err != nil {
		return err
	}
	_, err = fmt.Fprintf(c.Stdout, "%s and %s.sig: %d feeds\n", path, path, len(feeds))
	return err
}

// PublicKey is the option of who reads a snapshot.
type PublicKey struct {
	Key string `long:"key" value-name:"FILE" required:"yes" description:"public key of who made the snapshot"`
}

// check verifies a snapshot and returns a copy of it, in memory or in a file of the caller:
// nobody can change it after the check.
func (k PublicKey) check(path string, to io.Writer) (*vulndb.Verifier, error) {
	b, err := os.ReadFile(k.Key)
	if err != nil {
		return nil, err
	}
	v, err := vulndb.NewVerifier(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", k.Key, err)
	}
	sig, err := os.ReadFile(path + ".sig")
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	digest, err := vulndb.Digest(io.TeeReader(f, to))
	if err != nil {
		return nil, err
	}
	return v, v.Verify(digest, bytes.TrimSpace(sig))
}

type verifyArgs struct {
	cli *CLI
	PublicKey
	Args struct {
		File string `positional-arg-name:"file" required:"yes"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (a *verifyArgs) Execute([]string) error {
	v, err := a.check(a.Args.File, io.Discard)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(a.cli.Stdout, "%s was signed with the key %s\n", a.Args.File, v.ID())
	return err
}

type importArgs struct {
	cli *CLI
	PublicKey
	Force bool `long:"force" description:"load also the feeds that are older than those of the server"`
	Args  struct {
		File string `positional-arg-name:"file" required:"yes"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (a *importArgs) Execute([]string) error {
	c := a.cli
	cfg, st, err := c.open()
	if err != nil {
		return err
	}
	defer st.Close()
	dir := filepath.Join(cfg.DataDir, "vulndb")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "feed-*") // the updater removes those left behind
	if err != nil {
		return err
	}
	defer func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()) }()
	if _, err := a.check(a.Args.File, tmp); err != nil {
		return err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, skipped, err := vulndb.Import(c.ctx, st, tmp, a.Force)
	for _, f := range skipped {
		fmt.Fprintf(c.Stderr, "feed %s was not loaded: the data of the server is newer (--force loads it anyway)\n", f.Name)
	}
	return errors.Join(err, c.showFeeds(st))
}
