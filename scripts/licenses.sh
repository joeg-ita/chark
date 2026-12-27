#!/bin/sh
# Prints the licenses of what is linked in the programs, for every platform of a release:
# whoever distributes a program must include them. A module without a license is an error.
set -eu
export LC_ALL=C # the order of sort must not depend on the language of the machine
cd "$(dirname "$0")/.."
echo "chark contains the Go standard library and the following modules, with their licenses."
echo "Their sources are at https://proxy.golang.org/<module>/@v/<version>.zip"
printf '\n%s\nGo standard library, %s\n\n' "$(printf '%080d' 0 | tr 0 =)" "$(go env GOVERSION)"
cat "$(go env GOROOT)/LICENSE"
modules=$(for os in linux darwin windows; do
	CGO_ENABLED=0 GOOS=$os go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/...
done | sort -u)
echo "$modules" | while read -r path version dir; do
	printf '\n%s\n%s %s\n' "$(printf '%080d' 0 | tr 0 =)" "$path" "$version"
	n=0
	for f in "$dir"/*; do
		case "$(basename "$f" | tr '[:upper:]' '[:lower:]')" in
		*.go) ;;
		license* | licence* | copying* | unlicense* | notice* | patents*)
			[ -f "$f" ] || continue
			printf '\n--- %s\n\n' "$(basename "$f")"
			cat "$f"
			n=$((n + 1))
			;;
		esac
	done
	[ $n -gt 0 ] || { echo "licenses: $path $version has no license" >&2; exit 1; }
done
