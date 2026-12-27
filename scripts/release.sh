#!/bin/sh
# Builds in dist/ the archives of a release: release.sh v1.2.3. The same commit and version of
# Go give the same bytes. Needs GNU tar. With a tag and no other file in the repository, the
# programs carry the version and the commit also for who inspects them.
set -eu
cd "$(dirname "$0")/.."
version=${1:?usage: $0 vMAJOR.MINOR.PATCH}
echo "$version" | grep -Eqx 'v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?' || { echo "release: $version is not a version such as v1.2.3" >&2; exit 1; }
name=${version#v}
date=$(git log -1 --format=%ct)
rm -rf dist
mkdir dist
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
./scripts/licenses.sh >"$work/THIRD_PARTY_LICENSES"
for platform in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
	os=${platform%/*} arch=${platform#*/}
	dir="$work/chark_${name}_${os}_$arch"
	mkdir "$dir"
	cp LICENSE README.md CHANGELOG.md "$work/THIRD_PARTY_LICENSES" "$dir"
	programs="./cmd/chark ./cmd/chark-server"
	[ "$os" != windows ] || programs=./cmd/chark # the server is only tested on Unix
	# shellcheck disable=SC2086
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=true \
		-ldflags "-s -w -X github.com/joeg-ita/chark/internal/version.Version=$version" -o "$dir/" $programs
	chmod -R u=rwX,go=rX "$dir"
	tar -C "$work" --sort=name --mtime="@$date" --owner=0 --group=0 --numeric-owner --format=ustar -cf - "$(basename "$dir")" |
		gzip -9n >"dist/$(basename "$dir").tar.gz"
done
(cd dist && sha256sum ./*.tar.gz | sed 's# \./# #' >SHA256SUMS)
echo "release: $(find dist -name '*.tar.gz' | wc -l) archives in dist/"
