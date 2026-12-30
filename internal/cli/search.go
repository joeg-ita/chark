package cli

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/joeg-ita/chark/internal/client"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
)

type searchComponentCmd struct {
	cli       *CLI
	Version   string `long:"version" value-name:"VERSIONS" description:"which versions: 2.14.1, 2.14.*, <2.15.0 or '>=2.0, <2.15'"`
	Ecosystem string `long:"ecosystem" value-name:"NAME" description:"only of this ecosystem, e.g. maven"`
	Limit     int    `short:"n" long:"limit" default:"50" description:"how many to show, 0 for all"`
	Args      struct {
		Name string `positional-arg-name:"name" description:"e.g. log4j-core or org.apache.logging.log4j:log4j-core; * is a wildcard" required:"yes"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (s *searchComponentCmd) Execute([]string) error {
	c := s.cli
	cl, _, err := c.connect()
	if err != nil {
		return err
	}
	query := url.Values{"name": {s.Args.Name}, "version": {s.Version}, "ecosystem": {s.Ecosystem}}
	var out api.ComponentMatchList
	out.Items, err = pages(c, cl, client.Path("search", "components"), query, s.Limit, func(l api.ComponentMatchList) ([]api.ComponentMatch, string) {
		out.Coverage, out.NotCompared, out.NextCursor = l.Coverage, l.NotCompared, l.NextCursor
		return l.Items, l.NextCursor
	})
	if err != nil {
		return err
	}
	if out.NotCompared > 0 {
		fmt.Fprintf(c.Stderr, "note: %d components have a version that cannot be compared, and are not listed\n", out.NotCompared)
	}
	c.searchNotes(out.Coverage, out.NextCursor != "" && len(out.Items) == s.Limit, len(out.Items))
	return c.show(out, []string{"PROJECT", "TARGET", "COMPONENT", "VERSION", "ECOSYSTEM", "SCAN"}, rows(out.Items, func(m api.ComponentMatch) []string {
		return []string{m.Project, m.Target, development(m.Component, m.Development), m.Version, m.Ecosystem, m.Scan}
	}))
}

func development(name string, dev bool) string {
	if dev {
		name += " (dev)"
	}
	return name
}

type searchVulnerabilityCmd struct {
	cli       *CLI
	Severity  string `long:"severity" choice:"critical" choice:"high" choice:"medium" choice:"low" choice:"unknown" description:"only those at least this severe"`
	Exploited bool   `long:"exploited" description:"only those known to be exploited"`
	Limit     int    `short:"n" long:"limit" default:"50" description:"how many to show, 0 for all"`
	Args      struct {
		ID string `positional-arg-name:"id" description:"CVE, or another name such as GHSA-...; it can be left out with an option"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (s *searchVulnerabilityCmd) Execute([]string) error {
	c := s.cli
	cl, _, err := c.connect()
	if err != nil {
		return err
	}
	query := url.Values{"id": {s.Args.ID}, "severity": {s.Severity}}
	if s.Exploited {
		query.Set("exploited", "true")
	}
	var out api.VulnerabilityMatchList
	out.Items, err = pages(c, cl, client.Path("search", "vulnerabilities"), query, s.Limit, func(l api.VulnerabilityMatchList) ([]api.VulnerabilityMatch, string) {
		out.Coverage, out.NextCursor = l.Coverage, l.NextCursor
		return l.Items, l.NextCursor
	})
	if err != nil {
		return err
	}
	if n := out.Coverage.Unchecked; n > 0 {
		fmt.Fprintf(c.Stderr, "note: %d targets have components without vulnerability data: they may be affected too\n", n)
	}
	c.searchNotes(out.Coverage, out.NextCursor != "" && len(out.Items) == s.Limit, len(out.Items))
	return c.show(out, []string{"PROJECT", "TARGET", "VULNERABILITY", "SEVERITY", "EXPLOITED", "COMPONENT", "VERSION", "FIXED", "ASSESSMENT"}, rows(out.Items, func(m api.VulnerabilityMatch) []string {
		exploited := ""
		if m.Exploited {
			exploited = "yes"
		}
		return []string{m.Project, m.Target, m.ID, m.Severity, exploited, development(m.Component, m.Development), m.Version, strings.Join(m.Fixed, ", "), m.Assessment}
	}))
}

type searchCryptoCmd struct {
	cli         *CLI
	Type        string `long:"type" choice:"algorithm" choice:"protocol" choice:"certificate" choice:"key" description:"only of this type"`
	Quantum     string `long:"quantum" choice:"vulnerable" choice:"hybrid" choice:"resistant" choice:"weak" choice:"unknown" description:"only what a quantum computer breaks (vulnerable), what is weak already, ..."`
	Fingerprint string `long:"fingerprint" value-name:"SHA-256" description:"a certificate, or a key by its public key"`
	Library     string `long:"library" value-name:"NAME" description:"only where the code calls this library; * is a wildcard"`
	Limit       int    `short:"n" long:"limit" default:"50" description:"how many to show, 0 for all"`
	Args        struct {
		Name string `positional-arg-name:"name" description:"e.g. RSA, MD5, AES-*-ECB, 'TLS 1.0' or the name of a certificate; * is a wildcard; it can be left out with an option"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (s *searchCryptoCmd) Execute([]string) error {
	c := s.cli
	cl, _, err := c.connect()
	if err != nil {
		return err
	}
	if s.Type == "key" {
		s.Type = model.AssetMaterial
	}
	query := url.Values{"name": {s.Args.Name}, "type": {s.Type}, "quantum": {s.Quantum}, "fingerprint": {s.Fingerprint}, "library": {s.Library}}
	var out api.CryptoMatchList
	out.Items, err = pages(c, cl, client.Path("search", "crypto"), query, s.Limit, func(l api.CryptoMatchList) ([]api.CryptoMatch, string) {
		out.Coverage, out.NextCursor = l.Coverage, l.NextCursor
		return l.Items, l.NextCursor
	})
	if err != nil {
		return err
	}
	if n := out.Coverage.NoCryptography; n > 0 {
		fmt.Fprintf(c.Stderr, "note: the cryptography of %d targets was not looked for\n", n)
	}
	c.searchNotes(out.Coverage, out.NextCursor != "" && len(out.Items) == s.Limit, len(out.Items))
	return c.show(out, []string{"PROJECT", "TARGET", "NAME", "QUANTUM", "USED BY", "LIBRARY", "PLACES", "SCAN"}, rows(out.Items, func(m api.CryptoMatch) []string {
		name := m.Name
		if m.Algorithm != "" && !strings.Contains(name, m.Algorithm) {
			name += " (" + m.Algorithm + ")"
		}
		if m.Linked {
			name += " (linked)"
		}
		return []string{m.Project, m.Target, development(name, m.Development), m.Quantum, strings.TrimSpace(m.Component + " " + m.Version), strings.TrimSpace(m.Library + " " + m.LibraryVersion), strconv.Itoa(m.Places), m.Scan}
	}))
}

// searchNotes says what the list may lack: an empty one must not look like a safe one.
func (c *CLI) searchNotes(v api.SearchCoverage, more bool, n int) {
	if v.NotIndexed > 0 {
		fmt.Fprintf(c.Stderr, "note: the last result of %d targets is not searchable, or not yet\n", v.NotIndexed)
	}
	if more {
		fmt.Fprintf(c.Stderr, "note: only the first %d are shown: use --limit\n", n)
	}
	if n == 0 && !c.global.JSON {
		fmt.Fprintf(c.Stderr, "nothing found in the last results of %d targets\n", v.Targets)
	}
}
