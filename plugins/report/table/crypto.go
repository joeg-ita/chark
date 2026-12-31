package table

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/joeg-ita/chark/pkg/model"
)

// maxCertificates is how many certificates are listed: a bundle of authorities has hundreds.
const maxCertificates = 20

// crypto writes what cryptography is used; what a library only offers is just counted.
func crypto(s *model.Scan, w io.Writer) error {
	if len(s.CryptoAssets) == 0 {
		return nil
	}
	names := map[string]string{}
	for _, c := range s.Components {
		names[c.ID] = c.Name
	}
	kind := map[string]string{}
	assets := map[string][]*model.CryptoAsset{}
	for _, a := range s.CryptoAssets {
		kind[a.ID] = a.AssetType
		assets[a.AssetType] = append(assets[a.AssetType], a)
	}
	users, certs, keys, used := map[string][]string{}, map[string]int{}, map[string]int{}, map[string]bool{}
	for _, r := range s.Relationships {
		if r.Type != model.RelUses {
			continue
		}
		used[r.To] = true
		switch kind[r.From] {
		case model.AssetCertificate:
			certs[r.To]++
		case model.AssetMaterial:
			keys[r.To]++
		default:
			users[r.To] = append(users[r.To], cmp.Or(names[r.From], r.From))
		}
	}
	usedBy := func(id string) string {
		list := slices.Compact(slices.Sorted(slices.Values(users[id])))
		if len(list) > 3 {
			list = append(list[:3], fmt.Sprintf("+%d", len(list)-3))
		}
		if n := certs[id]; n > 0 {
			list = append(list, fmt.Sprintf("%d certificates", n))
		}
		if n := keys[id]; n > 0 {
			list = append(list, fmt.Sprintf("%d keys", n))
		}
		return dash(strings.Join(list, ", "))
	}
	level := func(n *int) string {
		if n == nil {
			return "?"
		}
		return strconv.Itoa(*n)
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	offered, algorithms := 0, 0
	for _, a := range assets[model.AssetAlgorithm] {
		if !used[a.ID] {
			offered++
			continue
		}
		if algorithms++; algorithms == 1 {
			fmt.Fprintln(tw, "\nALGORITHM\tPRIMITIVE\tBITS\tPQ LEVEL\tFOUND\tUSED BY")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", a.Name, a.Algorithm.Primitive, level(a.Algorithm.ClassicalLevel), level(a.Algorithm.QuantumLevel), times(len(a.Evidence)), usedBy(a.ID))
	}
	for i, a := range assets[model.AssetProtocol] {
		if i == 0 {
			fmt.Fprintln(tw, "\nPROTOCOL\tCIPHER SUITES\tFOUND\tUSED BY")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", a.Name, times(len(a.Protocol.CipherSuites)), times(len(a.Evidence)), usedBy(a.ID))
	}
	now, expired := s.Metadata.StartedAt, 0
	list := slices.SortedStableFunc(slices.Values(assets[model.AssetCertificate]), func(a, b *model.CryptoAsset) int {
		return a.Certificate.NotAfter.Compare(b.Certificate.NotAfter)
	})
	for i, a := range list {
		c := a.Certificate
		old := c.NotAfter.Before(now)
		if old {
			expired++
		}
		if i >= maxCertificates {
			continue
		}
		if i == 0 {
			fmt.Fprintln(tw, "\nCERTIFICATE\tEXPIRES\tKEY\tSIGNATURE\tLOCATION")
		}
		expires := c.NotAfter.Format(time.DateOnly)
		if old {
			expires += " (expired)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", printable(a.Name), expires, name(s, c.PublicKey), name(s, c.Signature), location(a))
	}
	private := 0
	first := true
	for _, a := range assets[model.AssetMaterial] {
		if a.Material.Type == model.MaterialPrivateKey {
			private++
		}
		if a.Material.Type == model.MaterialPublicKey {
			continue
		}
		if first {
			fmt.Fprintln(tw, "\nKEY\tFORMAT\tENCRYPTED\tLOCATION")
			first = false
		}
		enc := "no"
		if a.Material.Encrypted {
			enc = "yes"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", a.Name, dash(a.Material.Format), enc, location(a))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if n := len(list); n > maxCertificates {
		fmt.Fprintf(w, "… %d more certificates\n", n-maxCertificates)
	}
	if _, err := fmt.Fprintf(w, "\ncryptography: %d algorithms (%d more offered by libraries, use not seen), %d protocols, %d certificates (%d expired), %d private keys\n",
		algorithms, offered, len(assets[model.AssetProtocol]), len(list), expired, private); err != nil {
		return err
	}
	if s.PQC == nil {
		return nil
	}
	vulnerable := 0
	for _, a := range s.PQC.Assets {
		if a.Quantum == model.QuantumVulnerable && !a.Linked && !a.Harmless {
			vulnerable++
		}
	}
	_, err := fmt.Fprintf(w, "post-quantum: %d of these must be migrated (chark report -f pqc has the plan)\n", vulnerable)
	return err
}

func times(n int) string {
	if n == 0 {
		return "-"
	}
	return strconv.Itoa(n)
}

func name(s *model.Scan, id string) string {
	if a := s.Asset(id); a != nil {
		return a.Name
	}
	return "-"
}

func location(a *model.CryptoAsset) string {
	if len(a.Evidence) == 0 {
		return "-"
	}
	e := a.Evidence[0]
	out := e.Location
	if e.Symbol != "" {
		out += " " + printable(e.Symbol)
	}
	if e.Context != "" {
		out += ", " + printable(e.Context)
	}
	if n := len(a.Evidence); n > 1 {
		out += fmt.Sprintf(" (+%d)", n-1)
	}
	return out
}

// printable keeps on its line the text that comes from the files: it could break the table.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}
