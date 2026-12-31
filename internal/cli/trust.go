package cli

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/joeg-ita/chark/internal/client"
	"github.com/joeg-ita/chark/pkg/api"
)

type trustCmd struct {
	cli         *CLI
	Fingerprint string `long:"fingerprint" value-name:"SHA-256" description:"only the group of this certificate, or of the key with this public key"`
	All         bool   `long:"all" description:"also what is of a single target, the public authorities and the files of the tests"`
	Args        struct {
		Project string `positional-arg-name:"project" description:"only the groups with a key of this project"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (t *trustCmd) Execute([]string) error {
	c := t.cli
	cl, _, err := c.connect()
	if err != nil {
		return err
	}
	query := url.Values{"project": {t.Args.Project}, "fingerprint": {t.Fingerprint}, "all": {strconv.FormatBool(t.All)}}
	var out api.TrustMap
	if err := cl.Do(c.ctx, "GET", client.Path("trust")+"?"+query.Encode(), nil, &out); err != nil {
		return err
	}
	return c.showTrust(out)
}

func (c *CLI) showTrust(m api.TrustMap) error {
	note := func(n int, format string) {
		if n > 0 {
			fmt.Fprintf(c.Stderr, "note: "+format+"\n", n)
		}
	}
	note(m.Coverage.NotIndexed, "the last result of %d targets is not searchable, or not yet")
	note(m.Coverage.NoCryptography, "the certificates and the keys of %d targets were not looked for")
	note(m.ScanAgain, "%d targets must be scanned again: an older version did not say the key of their certificates")
	note(m.UnknownKeys, "%d private keys could be any: they are encrypted and do not say their public key")
	note(m.Unchecked, "who signed %d certificates was not checked: too many have the same names")
	note(m.More, "%d more groups are not shown: name a project or a --fingerprint")
	note(m.Hidden, "%d groups have nothing to coordinate and are not shown: use --all")
	if !m.EveryProject {
		fmt.Fprintln(c.Stderr, "note: only the projects that you can see: others may have the same keys")
	}
	if c.global.JSON {
		return c.show(m, nil, nil)
	}
	if len(m.Groups) == 0 {
		fmt.Fprintf(c.Stderr, "nothing to show in the last results of %d targets\n", m.Coverage.Targets)
	}
	for i, g := range m.Groups {
		if i > 0 {
			fmt.Fprintln(c.Stdout)
		}
		if err := c.showTrustGroup(i+1, g); err != nil {
			return err
		}
	}
	return nil
}

func (c *CLI) showTrustGroup(n int, g api.TrustGroup) error {
	names := trustNames(g)
	signers := map[string][]string{}
	for _, l := range g.Links {
		s := names[l.Issuer]
		if !l.Verified {
			s += " (by name)"
		}
		signers[l.Subject] = append(signers[l.Subject], s)
	}
	var keys, steps [][]string
	shared := ""
	for _, k := range g.Keys {
		var private, others []string
		for _, h := range k.Holders {
			at := h.Project + "/" + h.Target
			if h.Development {
				at += " (dev)"
			}
			if h.Private {
				private = append(private, at)
			} else {
				others = append(others, at)
			}
		}
		if k.Shared {
			shared = ": the same private key is in more targets"
		}
		keys = append(keys, []string{names[k.Fingerprint], k.Algorithm, k.Quantum, expiry(k.Certificates), strings.Join(distinct(signers[k.Fingerprint]), ", "),
			few(private, 5), few(others, 5)})
	}
	for i, s := range g.Order {
		of := make([]string, 0, len(s.Keys))
		for _, k := range s.Keys {
			of = append(of, names[k])
		}
		at := make([]string, 0, len(s.Places))
		for _, p := range s.Places {
			at = append(at, p.Project+"/"+p.Target)
		}
		if len(s.Missing) > 0 {
			missing := make([]string, 0, len(s.Missing))
			for _, k := range s.Missing {
				missing = append(missing, names[k])
			}
			at = append(at, "not known for "+few(missing, 5))
		}
		steps = append(steps, []string{strconv.Itoa(i + 1), s.Action, few(of, 5), few(at, 10)})
	}
	fmt.Fprintf(c.Stdout, "GROUP %d%s\n", n, shared)
	if err := c.show(nil, []string{"KEY", "ALGORITHM", "QUANTUM", "EXPIRES", "SIGNED BY", "PRIVATE KEY IN", "ALSO IN"}, keys); err != nil || len(steps) == 0 {
		return err
	}
	fmt.Fprintln(c.Stdout)
	return c.show(nil, []string{"STEP", "ACTION", "KEYS", "WHERE"}, steps)
}

// trustNames are short, with a part of the fingerprint: two keys can have the same name.
func trustNames(g api.TrustGroup) map[string]string {
	out := map[string]string{}
	for _, k := range g.Keys {
		out[k.Fingerprint] = k.Name + " " + k.Fingerprint[:min(8, len(k.Fingerprint))]
	}
	return out
}

// expiry is that of the certificate that lasts longer: until then the key is in use.
func expiry(certificates []api.TrustCertificate) string {
	var last time.Time
	for _, c := range certificates {
		if c.NotAfter != nil && c.NotAfter.After(last) {
			last = *c.NotAfter
		}
	}
	if last.IsZero() {
		return ""
	}
	return last.Format(time.DateOnly)
}

func distinct(in []string) (out []string) {
	seen := map[string]bool{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
