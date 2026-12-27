#!/bin/sh
# Makes a release in dist/ without publishing it, and checks it. Uses a database of its own in
# the PostgreSQL of the tests (make db-up).
set -eu
cd "$(dirname "$0")/.."
version=v0.0.0-test
engine=${CONTAINER_ENGINE:-docker}
db=release_test_$$
sql() { "$engine" exec chark-test-db psql -q -U chark -c "$1"; }
sum() { sha256sum "dist/chark_${version#v}_linux_arm64.tar.gz"; }
./scripts/release.sh $version
first=$(sum)
./scripts/licenses.sh | grep -E '^[a-z0-9.-]+\.[a-z]+/[^ ]+ v[0-9][^ ]*$' | LC_ALL=C sort -c || { echo "release-test: the licenses are not in the order of C" >&2; exit 1; }
# Another language, time zone and umask, as on another machine. Without that language installed
# it is the same as C.
(umask 077 && LC_ALL=en_US.UTF-8 TZ=Asia/Tokyo ./scripts/release.sh $version >/dev/null)
[ "$(sum)" = "$first" ] || { echo "release-test: the same sources gave another archive" >&2; exit 1; }
sql "CREATE DATABASE $db"
trap 'sql "DROP DATABASE $db WITH (FORCE)"' EXIT
CHARK_DATABASE_URL="postgres://chark:chark@127.0.0.1:${CHARK_TEST_DB_PORT:-55432}/$db?sslmode=disable" ./scripts/release-sbom.sh
tar -xzOf "dist/chark_${version#v}_linux_amd64.tar.gz" "chark_${version#v}_linux_amd64/THIRD_PARTY_LICENSES" | grep -q jackc/pgx
if ./scripts/notes.sh $version 2>/dev/null; then echo "release-test: a version without notes was accepted" >&2; exit 1; fi
if ./scripts/release.sh 1.2 2>/dev/null; then echo "release-test: 1.2 was accepted" >&2; exit 1; fi
echo "release-test: ok"
