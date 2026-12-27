#!/bin/sh
# Prints the section of CHANGELOG.md about a version: notes.sh v1.2.3. No section, no release.
set -eu
version=${1:?usage: $0 vMAJOR.MINOR.PATCH}
awk -v v="${version#v}" '
	/^## / { on = ($2 == v); if (on) found = 1; next }
	on { print; if ($0 ~ /[^[:space:]]/) text = 1 }
	END { if (!found || !text) { print "notes: CHANGELOG.md has no section \"## " v "\"" > "/dev/stderr"; exit 1 } }
' "$(dirname "$0")/../CHANGELOG.md"
