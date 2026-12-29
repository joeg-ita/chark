package servercli

import (
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"text/tabwriter"
	"time"

	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/store/postgres"
	"github.com/joeg-ita/chark/internal/vulndb"
)

func (c *CLI) updater(cfg *config.Server, st *postgres.Store) *vulndb.Updater {
	v := cfg.VulnDB
	return &vulndb.Updater{DB: st, Dir: filepath.Join(cfg.DataDir, "vulndb"), Logger: c.logger.With(slog.String("component", "vulndb")),
		Client: vulndb.NewClient(), Pause: 5 * time.Second, Now: time.Now,
		Sources: vulndb.Sources{OSV: v.OSVURL, KEV: v.KEVURL, EPSS: v.EPSSURL, NVD: v.NVDURL, EUVD: v.EUVDURL, FriendsOfPHP: v.FriendsOfPHPURL, RubySec: v.RubySecURL, Ecosystems: v.Ecosystems}}
}

func (c *CLI) vulnUpdate() error {
	cfg, st, err := c.open()
	if err != nil {
		return err
	}
	defer st.Close()
	uerr := c.updater(cfg, st).Update(c.ctx, 0)
	return errors.Join(uerr, c.showFeeds(st))
}

func (c *CLI) vulnStatus() error {
	_, st, err := c.open()
	if err != nil {
		return err
	}
	defer st.Close()
	return c.showFeeds(st)
}

func (c *CLI) showFeeds(st *postgres.Store) error {
	feeds, err := st.VulnFeeds(c.ctx)
	if err != nil {
		return err
	}
	if len(feeds) == 0 {
		_, err := fmt.Fprintln(c.Stdout, "no vulnerability data: run chark-server vulndb update")
		return err
	}
	w := tabwriter.NewWriter(c.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "FEED\tRECORDS\tDATE OF THE DATA\tLAST CHECK")
	for _, f := range vulndb.Summarize(feeds) {
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\n", f.Name, f.Records, f.UpdatedAt.UTC().Format(time.RFC3339), f.CheckedAt.UTC().Format(time.RFC3339))
	}
	return w.Flush()
}
