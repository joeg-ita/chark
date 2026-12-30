// Package versions compares versions with the rules of their ecosystem.
package versions

import (
	"fmt"
	"strings"

	"golang.org/x/mod/semver"
)

// Compare returns -1, 0 or 1. The ecosystem is the one of model.Component. A version that the
// ecosystem does not allow is an error: guessing would hide a vulnerability, or invent one.
func Compare(ecosystem, a, b string) (int, error) {
	switch ecosystem {
	case "maven":
		return compareMaven(a, b), nil // any string is a version
	case "pypi":
		return comparePEP440(a, b)
	case "pub":
		return comparePub(a, b)
	case "golang", "npm", "github", "hex", "swift":
		x, y := "v"+strings.TrimPrefix(a, "v"), "v"+strings.TrimPrefix(b, "v")
		for _, v := range []string{x, y} {
			if !semver.IsValid(v) {
				return 0, fmt.Errorf("%q is not a semantic version", v[1:])
			}
		}
		return semver.Compare(x, y), nil
	case "cargo":
		return compareCargo(a, b)
	case "nuget":
		return compareNuGet(a, b)
	case "composer":
		return compareComposer(a, b)
	case "gem":
		return compareGem(a, b)
	case "conan", "vcpkg":
		return compareNative(a, b)
	// The packages of the distributions, and the sources of their vulnerabilities.
	case "deb", "debian", "ubuntu":
		return compareDeb(a, b)
	case "apk", "alpine", "wolfi":
		return compareApk(a, b)
	case "rpm", "redhat", "rocky", "almalinux":
		return compareRPM(a, b)
	}
	return 0, fmt.Errorf("versions of the ecosystem %q cannot be compared", ecosystem)
}
