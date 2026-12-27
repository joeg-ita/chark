#!/bin/sh
# Adds to dist/ the SBOM of the archives made by release.sh, written by chark itself: the
# programs in the archive of this machine scan all of them. Needs an empty database, in
# CHARK_DATABASE_URL, and openssl.
set -eu
cd "$(dirname "$0")/.."
: "${CHARK_DATABASE_URL:?set it to an empty database}"
port=${CHARK_PORT:-18082}
set -- dist/chark_*_"$(go env GOOS)_$(go env GOARCH)".tar.gz
[ -f "$1" ] || { echo "release-sbom: run release.sh first" >&2; exit 1; }
name=$(basename "$1" "_$(go env GOOS)_$(go env GOARCH).tar.gz")
work=$(mktemp -d)
server=
trap '[ -z "$server" ] || kill "$server" 2>/dev/null || true; rm -rf "$work"' EXIT
tar -xzf "$1" -C "$work" --strip-components=1
printf 'listen: "127.0.0.1:%s"\ndata_dir: %s/data\n' "$port" "$work" >"$work/server.yml"
mkdir "$work/data" "$work/in"
cp dist/*.tar.gz "$work/in"
password=$(openssl rand -hex 24)
echo "$password" | "$work/chark-server" -c "$work/server.yml" admin create release >/dev/null
"$work/chark-server" -c "$work/server.yml" serve 2>"$work/log" &
server=$!
export XDG_CONFIG_HOME="$work/config" CHARK_SERVER="http://127.0.0.1:$port" CHARK_PROJECT=release
unset CHARK_API_KEY || true
i=0
until curl -fs "$CHARK_SERVER/readyz" >/dev/null 2>&1; do
	i=$((i + 1))
	[ $i -lt 60 ] || { cat "$work/log" >&2; exit 1; }
	sleep 0.5
done
echo "$password" | "$work/chark" login -u release >/dev/null
"$work/chark" project create release >/dev/null
"$work/chark" scan "$work/in" --target chark -o dist -f "cyclonedx-json=$name.cdx.json" -f "spdx-json=$name.spdx.json"
for f in "dist/$name.cdx.json" "dist/$name.spdx.json"; do
	grep -q jackc/pgx "$f" || { echo "release-sbom: $f is not the SBOM of chark" >&2; exit 1; }
done
(cd dist && sha256sum "$name.cdx.json" "$name.spdx.json" >>SHA256SUMS && sha256sum --quiet -c SHA256SUMS)
echo "release-sbom: $name.cdx.json and $name.spdx.json"
