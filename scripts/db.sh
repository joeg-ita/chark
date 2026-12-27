#!/bin/sh
# Starts and stops the PostgreSQL used by the tests, in a throwaway container: data is in
# memory and the port is reachable only from this machine. Uses docker if the current user
# can reach it, otherwise podman; CONTAINER_ENGINE forces one of them.
set -eu
name=chark-test-db
image=${CHARK_TEST_DB_IMAGE:-docker.io/library/postgres:18-alpine}
port=${CHARK_TEST_DB_PORT:-55432}

engine=${CONTAINER_ENGINE:-}
if [ -z "$engine" ]; then
	if docker info >/dev/null 2>&1; then
		engine=docker
	elif podman info >/dev/null 2>&1; then
		engine=podman
	else
		echo "db: neither docker nor podman is usable by this user" >&2
		exit 1
	fi
fi

case "${1:-}" in
up)
	if [ -z "$("$engine" ps -q --filter "name=^$name\$")" ]; then
		"$engine" rm -f "$name" >/dev/null 2>&1 || true
		"$engine" run -d --name "$name" -p "127.0.0.1:$port:5432" --tmpfs /var/lib/postgresql \
			-e POSTGRES_USER=chark -e POSTGRES_PASSWORD=chark -e POSTGRES_DB=chark \
			"$image" -c fsync=off -c max_connections=300 >/dev/null
	fi
	i=0
	# Over TCP: during its initialization the image only listens on the local socket.
	until "$engine" exec "$name" pg_isready -q -h 127.0.0.1 -U chark; do
		i=$((i + 1))
		if [ "$i" -gt 60 ]; then
			"$engine" logs "$name" >&2
			echo "db: PostgreSQL did not start" >&2
			exit 1
		fi
		sleep 0.5
	done
	echo "db: ready on 127.0.0.1:$port ($engine)"
	;;
down)
	"$engine" rm -f "$name" >/dev/null
	echo "db: removed"
	;;
*)
	echo "usage: $0 up|down" >&2
	exit 2
	;;
esac
