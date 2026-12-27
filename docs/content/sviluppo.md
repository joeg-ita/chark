# Development

## Requirements

Go 1.27 or later, and Docker or Podman for the PostgreSQL of the tests. No cgo.

```sh
make build      # bin/chark and bin/chark-server
make db-up      # PostgreSQL for the tests, with the data in memory, on port 55432
make check      # everything a change must pass
```

| Target | What it does |
|---|---|
| `make test`, `make race` | The tests, and the tests with the race detector. |
| `make cover` | Fails if a package has less than 80% of coverage. |
| `make lint`, `make fmt` | `go vet` and gofmt. |
| `make image`, `make image-test` | Builds the container image; starts it and makes a scan. |
| `make docs`, `make docs-serve` | Builds this site; serves it while you write. |
| `make proto` | Generates the gRPC code of the external plugins. |

The [architecture](concetti/architettura.md) says where things are. `CLAUDE.md` in the repository has the invariants to respect, in Italian.

## Rules of the project

- Every feature has its tests, and a task is finished when `make check` is green.
- A test does not use the Internet: git servers, vulnerability databases and identity providers are reproduced in memory.
- A new route must be in the table of the permissions in `internal/server/matrix_test.go`, for every role.
- The SBOM and SARIF reports are checked against the official schemas.
- Code and comments are in English.

To check a report made by chark:

```sh
CHARK_VALIDATE_CDX=$PWD/bom.json go test ./plugins/report/cyclonedx -run TestValidateFile
CHARK_VALIDATE_SPDX=$PWD/bom.spdx.json go test ./plugins/report/spdx -run TestValidateFile
CHARK_VALIDATE_SARIF=$PWD/chark.sarif go test ./plugins/report/sarif -run TestValidateFile
```

## This documentation

The pages are in `docs/content`: `page.md` is in English, `page.it.md` in Italian. A push on `master` publishes them. The tests fail if a command, a route of the API or a key of the configuration is missing from the reference pages, in either language. `docs/README.md` has the details.

## License

Apache License 2.0.
