package license

import "testing"

func TestSPDX(t *testing.T) {
	for in, want := range map[string]string{
		"MIT":                         "MIT",
		"apache-2.0":                  "Apache-2.0",
		"  Apache License 2.0 ":       "Apache-2.0",
		"The MIT License":             "MIT",
		"GPL-2.0":                     "GPL-2.0-only",
		"ISC License (ISCL)":          "ISC",
		"Eclipse Public License 2.0/": "EPL-2.0",
		"https://www.apache.org/licenses/LICENSE-2.0/": "Apache-2.0",
	} {
		if got, ok := SPDX(in); !ok || got != want {
			t.Errorf("SPDX(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "Some Custom License", "MIT OR Apache-2.0"} {
		if got, ok := SPDX(in); ok {
			t.Errorf("SPDX(%q) = %q, want unknown", in, got)
		}
	}
}
