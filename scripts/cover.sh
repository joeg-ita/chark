#!/bin/sh
# Fails if a package with code has a test coverage below the threshold (default 80%).
# Excluded: cmd/ and examples/ (main functions), generated code and the helpers used by the tests.
set -eu
min=${COVER_MIN:-80}
out=$(go test -cover ./... 2>&1) || { echo "$out"; exit 1; }
echo "$out" | awk -v min="$min" '
	/coverage: [0-9.]+% of statements/ {
		pkg = ($1 == "ok") ? $2 : $1
		if (pkg ~ /\/(cmd|examples)\// || pkg ~ /\/pluginpb$/ || pkg ~ /\/internal\/testutil$/ || pkg ~ /\/(plugintest|pgtest|gittest|imagetest|vulntest|oidctest|ldaptest|webtest)$/) next
		match($0, /coverage: [0-9.]+/)
		pct = substr($0, RSTART + 10, RLENGTH - 10) + 0
		low = pct < min
		printf "%-6s %5.1f%%  %s\n", low ? "LOW" : "ok", pct, pkg
		n++; bad += low
	}
	END {
		if (n == 0) { print "no coverage data"; exit 1 }
		if (bad) { printf "%d packages below %s%%\n", bad, min; exit 1 }
	}'
