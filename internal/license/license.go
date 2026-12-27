// Package license normalizes license names found in metadata to SPDX identifiers, when the
// mapping is unambiguous. Unknown names are kept as free text by the reporters.
package license

import "strings"

// known maps lower-case names and identifiers to the SPDX identifier.
var known = map[string]string{}

func init() {
	ids := []string{
		"0BSD", "AGPL-3.0-only", "AGPL-3.0-or-later", "Apache-1.1", "Apache-2.0", "Artistic-2.0",
		"BSD-2-Clause", "BSD-3-Clause", "BSL-1.0", "CC0-1.0", "CC-BY-4.0", "CDDL-1.0", "CDDL-1.1",
		"EPL-1.0", "EPL-2.0", "EUPL-1.2", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only",
		"GPL-3.0-or-later", "ISC", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only",
		"LGPL-3.0-or-later", "MIT", "MIT-0", "MPL-1.1", "MPL-2.0", "PSF-2.0", "Python-2.0",
		"Unlicense", "Unicode-3.0", "WTFPL", "Zlib", "BlueOak-1.0.0",
	}
	for _, id := range ids {
		known[strings.ToLower(id)] = id
	}
	aliases := map[string]string{
		"apache license, version 2.0": "Apache-2.0",
		"apache license 2.0":          "Apache-2.0",
		"apache 2.0":                  "Apache-2.0",
		"apache-2":                    "Apache-2.0",
		"apache 2":                    "Apache-2.0",
		"the apache software license, version 2.0":        "Apache-2.0",
		"the apache license, version 2.0":                 "Apache-2.0",
		"apache software license":                         "Apache-2.0",
		"https://www.apache.org/licenses/license-2.0":     "Apache-2.0",
		"http://www.apache.org/licenses/license-2.0":      "Apache-2.0",
		"https://www.apache.org/licenses/license-2.0.txt": "Apache-2.0",
		"http://www.apache.org/licenses/license-2.0.txt":  "Apache-2.0",
		"mit license":                          "MIT",
		"the mit license":                      "MIT",
		"bsd license":                          "BSD-3-Clause",
		"new bsd license":                      "BSD-3-Clause",
		"the bsd license":                      "BSD-3-Clause",
		"bsd-3":                                "BSD-3-Clause",
		"bsd-2":                                "BSD-2-Clause",
		"eclipse public license 2.0":           "EPL-2.0",
		"eclipse public license - v 2.0":       "EPL-2.0",
		"eclipse public license - v 1.0":       "EPL-1.0",
		"mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
		"isc license (iscl)":                   "ISC",
		"gpl-2.0":                              "GPL-2.0-only",
		"gpl-3.0":                              "GPL-3.0-only",
		"lgpl-2.1":                             "LGPL-2.1-only",
		"lgpl-3.0":                             "LGPL-3.0-only",
	}
	for k, v := range aliases {
		known[k] = v
	}
}

// SPDX returns the SPDX identifier of a license name, if known.
func SPDX(name string) (string, bool) {
	id, ok := known[strings.ToLower(strings.TrimRight(strings.TrimSpace(name), "/"))]
	return id, ok
}
