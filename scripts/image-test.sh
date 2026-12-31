#!/bin/sh
# Builds the image, starts deploy/compose.yml with a name and volumes of its own, and scans
# with an API key. Needs docker with compose, and bin/chark.
set -eu
cd "$(dirname "$0")/.."
export COMPOSE_PROJECT_NAME="chark-image-test-$$" CHARK_PORT="${CHARK_PORT:-18081}" CHARK_DB_PASSWORD="test$$"
compose() { docker compose -f deploy/compose.yml "$@"; }
tmp=$(mktemp -d)
code=0
trap 'code=$?; [ $code = 0 ] || compose logs --no-color server | tail -20; compose down -v >/dev/null 2>&1; rm -rf "$tmp"; exit $code' EXIT
compose up -d --build --quiet-pull

export XDG_CONFIG_HOME="$tmp" CHARK_SERVER="http://127.0.0.1:$CHARK_PORT" CHARK_PROJECT=web
unset CHARK_API_KEY || true
i=0
until curl -fs "$CHARK_SERVER/readyz" >/dev/null 2>&1; do
	i=$((i + 1))
	[ $i -lt 60 ] || { echo "image-test: the server did not start" >&2; exit 1; }
	sleep 0.5
done
echo "correct horse battery" | compose exec -T server /chark-server admin create root
echo "correct horse battery" | bin/chark login -u root
bin/chark project create web >/dev/null
CHARK_API_KEY=$(bin/chark key create ci)
export CHARK_API_KEY
bin/chark sbom internal >/dev/null
bin/chark scan go.mod | grep -q jackc/pgx
docker save chark-server -o "$tmp/server.tar"
bin/chark sbom "$tmp/server.tar" | grep -q jackc/pgx
[ "$(docker inspect -f '{{.Config.User}}' chark-server)" = 65532:65532 ]
# Without a database, a configuration and /tmp.
docker run --rm --network none -v "$PWD:/src:ro" chark-server try /src/go.mod | grep -q jackc/pgx
docker cp -q "$(compose ps -q server)":/licenses/THIRD_PARTY_LICENSES - | grep -aq jackc/pgx
compose stop server
[ "$(docker inspect -f '{{.State.ExitCode}}' "$(compose ps -aq server)")" = 0 ]
echo "image-test: ok ($(docker image inspect -f '{{.Size}}' chark-server) bytes)"
