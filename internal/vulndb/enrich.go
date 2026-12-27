package vulndb

import (
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/joeg-ita/chark/pkg/model"
)

// The NVD and the EUVD complete what the advisories say about a CVE. For the C and C++
// libraries, that have no advisories, the NVD says also what is affected: see products.go.

// Rating is what the NVD says about a CVE.
type Rating struct {
	CVSS []model.CVSS `json:"cvss,omitempty"`
	CWEs []string     `json:"cwes,omitempty"`
}

var cwe = regexp.MustCompile(`^CWE-[0-9]+$`)

type nvdMetric struct {
	Type string `json:"type"`
	Data struct {
		Vector string `json:"vectorString"`
	} `json:"cvssData"`
}

type nvdCVE struct {
	CVE struct {
		ID           string `json:"id"`
		Status       string `json:"vulnStatus"`
		Published    string `json:"published"`
		Descriptions []struct {
			Lang  string `json:"lang"`
			Value string `json:"value"`
		} `json:"descriptions"`
		Configurations []struct {
			Nodes []struct {
				Matches []cpeMatch `json:"cpeMatch"`
			} `json:"nodes"`
		} `json:"configurations"`
		Metrics struct {
			V40 []nvdMetric `json:"cvssMetricV40"`
			V31 []nvdMetric `json:"cvssMetricV31"`
			V30 []nvdMetric `json:"cvssMetricV30"`
			V2  []nvdMetric `json:"cvssMetricV2"`
		} `json:"metrics"`
		Weaknesses []struct {
			Description []struct {
				Value string `json:"value"`
			} `json:"description"`
		} `json:"weaknesses"`
	} `json:"cve"`
}

// rating returns nil if the NVD has nothing to add.
func (n *nvdCVE) rating() *Rating {
	r := &Rating{}
	for _, metrics := range [][]nvdMetric{n.CVE.Metrics.V40, n.CVE.Metrics.V31, n.CVE.Metrics.V30, n.CVE.Metrics.V2} {
		// One for each version: that of the NVD (Primary) rather than those it only reports.
		slices.SortStableFunc(metrics, func(a, b nvdMetric) int {
			switch {
			case a.Type == b.Type:
				return 0
			case a.Type == "Primary":
				return -1
			case b.Type == "Primary":
				return 1
			}
			return 0
		})
		for _, m := range metrics {
			if c, err := parseCVSS(m.Data.Vector); err == nil {
				r.CVSS = append(r.CVSS, c)
				break
			}
		}
	}
	for _, w := range n.CVE.Weaknesses {
		for _, d := range w.Description {
			if cwe.MatchString(d.Value) && !slices.Contains(r.CWEs, d.Value) {
				r.CWEs = append(r.CWEs, d.Value)
			}
		}
	}
	if n.CVE.Status == "Rejected" || len(r.CVSS)+len(r.CWEs) == 0 {
		return nil
	}
	return r
}

// loadNVD reads a yearly feed in the format 2.0, one record at a time: it has 200 MB.
func (u *Updater) loadNVD(ctx context.Context, f *Feed, file *os.File) error {
	gz, err := gzip.NewReader(file)
	if err != nil {
		return err
	}
	d := json.NewDecoder(io.LimitReader(gz, maxDownload))
	for {
		t, err := d.Token()
		if err != nil {
			return fmt.Errorf("no list of vulnerabilities: %w", err)
		}
		if t == "vulnerabilities" {
			break
		}
	}
	if t, err := d.Token(); err != nil || t != json.Delim('[') {
		return errors.New("vulnerabilities is not a list")
	}
	return u.DB.ReplaceRecords(ctx, f, func(yield func(Record, error) bool) {
		n := 0
		b, err := json.Marshal(coverage{f.Name, products().entries})
		if !yield(Record{Key: coverageKey, Data: b}, err) || err != nil {
			return
		}
		for d.More() {
			var c nvdCVE
			err := d.Decode(&c)
			if err == nil && c.CVE.ID == "" {
				err = errors.New("a record without id")
			}
			if err != nil {
				yield(Record{}, err)
				return
			}
			n++
			for product, a := range c.products() {
				b, err := json.Marshal(a)
				if !yield(Record{Key: productKey + product, Data: b}, err) || err != nil {
					return
				}
			}
			r := c.rating()
			if r == nil {
				continue
			}
			b, err := json.Marshal(r)
			if !yield(Record{Key: c.CVE.ID, Data: b}, err) || err != nil {
				return
			}
		}
		if _, err := d.Token(); err != nil {
			yield(Record{}, err) // cut
		} else if n == 0 {
			yield(Record{}, errors.New("the feed is empty"))
		}
	})
}

// loadEUVD reads the CSV with the identifiers of the European database: euvd_id,cve_id.
func (u *Updater) loadEUVD(ctx context.Context, f *Feed, file *os.File) error {
	r := csv.NewReader(file)
	r.ReuseRecord, r.FieldsPerRecord = true, 2
	head, err := r.Read()
	if err != nil {
		return err
	}
	if !slices.Equal(head, []string{"euvd_id", "cve_id"}) {
		return fmt.Errorf("unexpected header %q", head)
	}
	return u.DB.ReplaceRecords(ctx, f, func(yield func(Record, error) bool) {
		for n := 0; ; {
			row, err := r.Read()
			if err == io.EOF && n > 0 {
				return
			}
			if err != nil {
				yield(Record{}, err)
				return
			}
			if !strings.HasPrefix(row[0], "EUVD-") || !strings.HasPrefix(row[1], "CVE-") {
				continue // not all have a CVE
			}
			n++
			b, err := json.Marshal(row[0])
			if !yield(Record{Key: strings.Clone(row[1]), Data: b}, err) || err != nil {
				return
			}
		}
	})
}

// Add puts in e what a record of a feed says about its CVE.
func (e *Exploit) Add(feed string, data []byte) error {
	switch {
	case feed == KEV:
		e.KEV = &model.Exploited{}
		return json.Unmarshal(data, e.KEV)
	case feed == EUVD:
		var id string
		if err := json.Unmarshal(data, &id); err != nil {
			return err
		}
		e.EUVD = append(e.EUVD, id)
		return nil
	case strings.HasPrefix(feed, NVD+"-"):
		e.NVD = &Rating{}
		return json.Unmarshal(data, e.NVD)
	}
	return fmt.Errorf("the feed %q is not about CVEs", feed)
}

// Summarize joins the feeds of the NVD, one for each year, in one with the oldest dates.
func Summarize(feeds []Feed) []Feed {
	var out []Feed
	at := -1
	for _, f := range feeds {
		if !strings.HasPrefix(f.Name, NVD+"-") {
			out = append(out, f)
			continue
		}
		if at < 0 {
			f.Name = NVD
			at, out = len(out), append(out, f)
			continue
		}
		n := &out[at]
		n.Records += f.Records
		if f.UpdatedAt.Before(n.UpdatedAt) {
			n.UpdatedAt = f.UpdatedAt
		}
		if f.CheckedAt.Before(n.CheckedAt) {
			n.CheckedAt = f.CheckedAt
		}
	}
	return out
}
