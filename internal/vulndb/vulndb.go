// Package vulndb keeps a copy of the public databases of vulnerabilities and compares the
// components of a scan with it. Scans never use the network: only an update does.
package vulndb

import (
	"context"
	"encoding/json"
	"iter"
	"time"

	"github.com/joeg-ita/chark/pkg/model"
)

// Names of the feeds that are not advisories of an ecosystem.
const (
	KEV  = "kev"
	EPSS = "epss"
	EUVD = "euvd"
	NVD  = "nvd" // the feeds are nvd-<year>
)

// Ecosystems are those of model.Component with their name in OSV.
var Ecosystems = map[string]string{
	"maven": "Maven", "golang": "Go", "pypi": "PyPI", "npm": "npm",
	"nuget": "NuGet", "composer": "Packagist", "cargo": "crates.io", "gem": "RubyGems",
	"debian": "Debian", "ubuntu": "Ubuntu", "alpine": "Alpine", "wolfi": "Wolfi",
	"pub": "Pub", "hex": "Hex", "swift": "SwiftURL", "github": "GitHub Actions",
	"redhat": "Red Hat", "rocky": "Rocky Linux", "almalinux": "AlmaLinux",
}

// NotDefault are those that a server loads only if it is asked to: they are large.
var NotDefault = []string{"ubuntu", "wolfi"}

// Feed is the state of a source of data. That of an ecosystem has its name.
type Feed struct {
	Name      string    `db:"name"`
	ETag      string    `db:"etag"`
	UpdatedAt time.Time `db:"updated_at"` // date of the data
	CheckedAt time.Time `db:"checked_at"` // last time the source was asked
	Records   int64     `db:"records"`
}

// Advisory is what a source says about one package.
type Advisory struct {
	ID        string       `json:"id"`
	By        string       `json:"by,omitempty"` // the advisory, if ID is the vulnerability that it is about
	Aliases   []string     `json:"aliases,omitempty"`
	Summary   string       `json:"summary,omitempty"`
	URL       string       `json:"url,omitempty"`      // "" for those of OSV and of the NVD
	Severity  string       `json:"severity,omitempty"` // "" if it does not say
	CVSS      []model.CVSS `json:"cvss,omitempty"`
	CWEs      []string     `json:"cwes,omitempty"`
	Published *time.Time   `json:"published,omitempty"`
	Modified  *time.Time   `json:"modified,omitempty"`
	Ranges    [][]Event    `json:"ranges,omitempty"`
	// Versions are the affected ones not in a range.
	Versions []string `json:"versions,omitempty"`
	// Unmapped: the source says that its ranges are not those of the published versions.
	Unmapped bool `json:"unmapped,omitempty"`
	// Pending: the source has not said the affected versions yet.
	Pending bool `json:"pending,omitempty"`
	// Imports are the packages and functions with the problem; only the Go database has them.
	Imports []model.VulnImport `json:"imports,omitempty"`
}

// Event of a range, as in OSV; one field is set. Introduced "0" is the first version. After is
// only of the NVD: the versions that follow it are affected.
type Event struct {
	After        string `json:"after,omitempty"`
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

// Record is a piece of a feed as stored.
type Record struct {
	Key  string          `db:"key" json:"key"`   // a package, a CVE, or a product of the NVD
	Data json.RawMessage `db:"data" json:"data"` // an Advisory, or what the feed says of the CVE
}

// Exploit is what is known of a CVE besides the packages with it.
type Exploit struct {
	CVE   string           `json:"cve"`
	KEV   *model.Exploited `json:"kev,omitempty"`
	Score *model.EPSS      `json:"epss,omitempty"`
	EUVD  []string         `json:"-"` // its identifiers in the European database
	NVD   *Rating          `json:"-"`
}

// Data is what the scans are compared with.
type Data interface {
	// VulnFeeds returns the feeds loaded at least once.
	VulnFeeds(ctx context.Context) ([]Feed, error)
	// Advisories returns the records of the packages of an ecosystem or, for NVD, those of its
	// products in every year.
	Advisories(ctx context.Context, ecosystem string, packages []string) ([]Record, error)
	Exploits(ctx context.Context, cves []string) ([]Exploit, error)
}

// DB is where the data is.
type DB interface {
	Data
	// AsOf is the data as it was here at a time, without the EPSS scores.
	AsOf(at time.Time) Data

	// TouchFeed records that the source has nothing new.
	TouchFeed(ctx context.Context, name string, at time.Time) error
	// The replacements are atomic: a scan sees all the old data or all the new. An error of
	// the sequence cancels them. They set f.Records.
	// ReplaceRecords is for all the feeds but EPSS. It keeps the versions of before.
	ReplaceRecords(ctx context.Context, f *Feed, records iter.Seq2[Record, error]) error
	ReplaceScores(ctx context.Context, f *Feed, exploits iter.Seq2[Exploit, error]) error
}
