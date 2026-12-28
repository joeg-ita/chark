package vulndb

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/joeg-ita/chark/pkg/model"
)

// The distributions correct a vulnerability without changing the version of the program, and
// each release has its own packages. So their records have the release in the key: "12/openssl".
// Debian, Ubuntu, Alpine and Wolfi name the source of the packages, the others the packages.

// distros are the feeds of the distributions, with the release in the names of OSV.
var distros = map[string]*regexp.Regexp{
	"debian":    regexp.MustCompile(`^Debian:(\d+)$`),
	"ubuntu":    regexp.MustCompile(`^Ubuntu:(\d+\.\d+)(?::LTS)?$`), // not those of the paid support
	"alpine":    regexp.MustCompile(`^Alpine:(v\d+\.\d+)$`),
	"wolfi":     regexp.MustCompile(`^(Wolfi)$`),
	"redhat":    regexp.MustCompile(`^Red Hat:enterprise_linux:(\d+)`),
	"rocky":     regexp.MustCompile(`^Rocky Linux:(\d+)`),
	"almalinux": regexp.MustCompile(`^AlmaLinux:(\d+)`),
}

// releaseKey is the key of a record that only says that a release is covered: without it "no
// vulnerabilities" would also be the answer for a release that nobody follows.
func releaseKey(release string) string { return release + "/" }

// recordKey returns the key of a package of OSV in a feed; ok is false if it is not of that.
func recordKey(feed, ecosystem, name string) (key string, ok bool) {
	d := distros[feed]
	if d == nil {
		return packageName(feed, name), ecosystem == Ecosystems[feed]
	}
	m := d.FindStringSubmatch(ecosystem)
	if m == nil || strings.HasSuffix(name, "-debuginfo") || strings.HasSuffix(name, "-debugsource") { // a lot, and never installed
		return "", false
	}
	return releaseKey(m[1]) + name, true
}

// releaseOf returns the release as in the records, from the version in os-release.
func releaseOf(feed, version string) string {
	major, rest, _ := strings.Cut(version, ".")
	switch feed {
	case "ubuntu":
		return version
	case "alpine":
		minor, _, _ := strings.Cut(rest, ".")
		if strings.Contains(version, "_") { // 3.21.0_alpha20240807 is "edge"
			return "edge"
		}
		return "v" + major + "." + minor
	case "wolfi":
		return "Wolfi"
	}
	return major
}

// distroPackage says how a package of a distribution is called in the feeds.
func distroPackage(p packageurl.PackageURL) (feed, name, version, label string) {
	q := p.Qualifiers.Map()
	if feed = p.Namespace; feed == "" {
		feed = p.Type // an unknown distribution
	}
	if q["modularity"] != "" {
		// The advisories do not say the stream of the module: a package of an old stream that is
		// still supported would look affected, and the other way round.
		feed += "-modules"
	}
	name, version = p.Name, p.Version
	if e := q["epoch"]; e != "" {
		version = e + ":" + version
	}
	if up := q["upstream"]; up != "" && p.Type != "rpm" {
		source, v, ok := strings.Cut(up, "@")
		if name = source; ok {
			version = v
		}
	}
	_, release, _ := strings.Cut(q["distro"], "-")
	return feed, releaseKey(releaseOf(feed, release)) + name, version, name
}

// byCVE divides an advisory of a distribution, which may be about many vulnerabilities, so that
// they are not taken for one. Its severity is that of the worst: it is left out.
func byCVE(a Advisory, names []string) []Advisory {
	var cves []string
	for _, n := range names {
		if strings.HasPrefix(n, "CVE-") && !slices.Contains(cves, n) {
			cves = append(cves, n)
		}
	}
	if len(cves) == 0 {
		return []Advisory{a}
	}
	var out []Advisory
	for _, c := range cves {
		one := a
		one.ID, one.By, one.Aliases = c, a.ID, nil
		if len(cves) > 1 {
			one.Severity, one.CVSS, one.Summary = "", nil, ""
		}
		out = append(out, one)
	}
	return out
}

// distroSeverity is what the distribution thinks, if it says so.
func distroSeverity(urgency string, severities []osvSeverity) string {
	if urgency == "unimportant" { // of Debian: no effect on the security of its package
		return model.SeverityLow
	}
	for _, s := range severities {
		if s.Type == "Ubuntu" {
			if s.Score == "negligible" {
				return model.SeverityLow
			}
			return label(s.Score)
		}
	}
	return ""
}

// covered returns the records that say which releases are in a feed.
func covered(releases map[string]bool) []Record {
	var out []Record
	for r := range releases {
		out = append(out, Record{Key: releaseKey(r), Data: json.RawMessage("{}")})
	}
	slices.SortFunc(out, func(a, b Record) int { return strings.Compare(a.Key, b.Key) })
	return out
}
