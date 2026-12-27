package versions

import "testing"

// Each list is in strictly increasing order.
var ordered = map[string][][]string{
	"maven": {
		{"1-alpha-1", "1-alpha2", "1-beta", "1-m3", "1-rc1", "1-rc2", "1-SNAPSHOT", "1", "1-sp", "1-foo", "1-1", "1.1"},
		{"1.0.0-RC1", "1.0.0.RELEASE", "1.0.1"},
		{"2.0-beta9", "2.0-rc1", "2.0", "2.3.1", "2.12.2", "2.14.1", "2.15.0"},
		{"9.4.35.v20201120", "9.4.36.v20210114", "9.4.36.v20210115"},
		{"2.9.10", "2.9.10.1", "2.9.10.8", "2.9.11"},
		{"30.1-android", "30.1-jre", "31.0-android"},
		{"20040616", "20231013", "99999999999999999999999", "100000000000000000000000"},
	},
	"pypi": {
		{"1.0.dev1", "1.0a1.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0+abc", "1.0+abc.1", "1.0+5", "1.0.post1.dev1", "1.0.post1", "1.1.dev1", "1.1", "1.10", "2004", "1!0.1"},
		{"4.2rc1", "4.2", "4.2.7", "4.2.10"},
	},
	"golang": {{"0.0.0-20190101000000-abcdefabcdef", "0.0.0-20200101000000-abcdefabcdef", "1.2.3-rc.1", "1.2.3", "v1.2.4", "1.10.0"}},
	"npm":    {{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0", "2"}},
	"cargo":  {{"0.0.0-0", "0.1.0", "1.0.0-alpha.2", "1.0.0-alpha.10", "1.0.0-rc.1", "1.0.0", "1.2.0", "1.10.0"}},
	"nuget": {
		{"1.0.0-1", "1.0.0-alpha", "1.0.0-alpha.2", "1.0.0-alpha.10", "1.0.0-Beta", "1.0.0-rc", "1.0", "1.0.0.1", "1.0.1", "1.0.10"},
		{"10.0.0-preview.7.25380.108", "10.0.0-rc.1.25451.107", "10.0.0"},
	},
	"composer": {
		{"1.0.0-dev", "1.0.0-alpha1", "1.0.0-beta.1", "v1.0.0-beta2", "1.0.0-RC1-dev", "1.0.0-RC1", "1.0.0", "1.0.0-p1", "1.0.0-patch2", "1.0.1", "1.0.x-dev", "1.1.0", "1.x-dev", "2"},
		{"2.4.6", "2.4.6-p1", "2.4.6-p10", "2.4.7-beta1", "2.4.7"},
	},
	"gem": {
		{"1.0.a", "1.0.0.beta1", "1.0.0.beta2", "1.0.0.pre.rc1", "1.0.0.rc1", "1.0", "1.0.0.1", "1.0.1", "1.0.10"},
		{"4.0.0-beta.2", "4.0.0", "6.0.6.1", "6.1.0.rc1", "6.1.0"},
	},
	"conan": {{"1.1.0", "1.1.1-pre1", "1.1.1", "1.1.1k", "1.1.1w", "3.0.0", "3.5.0-beta1", "3.5.0", "3.10.0"}},
	"vcpkg": {{"3.4.1", "3.5.0", "2024-01-01"}},
}

func TestOrder(t *testing.T) {
	for eco, lists := range ordered {
		for _, l := range lists {
			for i, a := range l {
				for j, b := range l {
					want := 0
					if i < j {
						want = -1
					} else if i > j {
						want = 1
					}
					if got, err := Compare(eco, a, b); got != want || err != nil {
						t.Errorf("%s: %s and %s: %d, %v; want %d", eco, a, b, got, err, want)
					}
				}
			}
		}
	}
}

func TestEqual(t *testing.T) {
	for _, c := range [][3]string{
		{"maven", "1", "1.0.0"}, {"maven", "1.0.0.Final", "1"}, {"maven", "1.0-GA", "1.0.RELEASE"}, {"maven", "1.0-rc1", "1.0-CR1"}, {"maven", "1.a1", "1-alpha-1"},
		{"maven", "1.foo", "1-foo"}, {"maven", "01.02", "1.2"}, {"maven", "1.0.0-x", "1-x"}, {"maven", "1_1", "1-1"},
		{"pypi", "1.0", "1.0.0"}, {"pypi", "v1.0-ALPHA.1", "1.0a1"}, {"pypi", "1.0-1", "1.0.post1"}, {"pypi", "1.0c1", "1.0rc1"}, {"pypi", "1.0.dev", "1.0dev0"},
		{"golang", "v1.2.3", "1.2.3+incompatible"}, {"npm", "1.2", "1.2.0"},
		{"cargo", "1.0.0+a", "1.0.0+b"}, {"nuget", "1.0", "1.0.0.0"}, {"nuget", "1.0.0-RC1", "1.0.0-rc1"}, {"nuget", "v01.2+x", "1.2"},
		{"composer", "v1.0", "1.0.0.0"}, {"composer", "1.0-b2", "1.0.0-beta2"}, {"composer", "1.0.0-stable", "1.0.0"}, {"composer", "1.X-dev", "1.x-dev"}, {"composer", "1.0+no-version", "1.0"},
		{"gem", "1", "1.0.0"}, {"gem", "1.0.0-rc1", "1.0.0.pre.rc1"}, {"gem", "1.0.0.a", "1.a"}, {"conan", "1.2_0", "v1.2"}, {"vcpkg", "1.2+build", "1.2+build"},
	} {
		if got, err := Compare(c[0], c[1], c[2]); got != 0 || err != nil {
			t.Errorf("%v: %d, %v", c, got, err)
		}
	}
}

func TestInvalid(t *testing.T) {
	for _, c := range [][3]string{{"pypi", "1.0", "latest"}, {"pypi", "2004x!", "1"}, {"golang", "(devel)", "1.0.0"}, {"npm", "1.0.0", "^1"}, {"cobol", "1", "1"},
		{"cargo", "1.0", "1.0.0"}, {"cargo", "1.0.0", "1"}, {"cargo", "1.0.0", "x"}, {"nuget", "1.0", "[1.0,)"}, {"nuget", "1.2.3.4.5", "1"}, {"composer", "dev-main", "1.0"}, {"composer", "1.0", "1.0-lts"},
		{"gem", "", "1"}, {"gem", "1", "x.1"}, {"conan", "cci.20200101", "1"}, {"vcpkg", "1", ""}} {
		if _, err := Compare(c[0], c[1], c[2]); err == nil {
			t.Errorf("%v accepted", c)
		}
	}
}
