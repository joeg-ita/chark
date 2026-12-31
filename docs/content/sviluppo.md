---
title: "Development: build, test and contribute to chark"
description: "Build chark from the sources, run the tests with PostgreSQL in a container, and learn the rules for a change to the scanner or the documentation."
---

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
| `make crypto-coverage` | How many names of the crypto libraries chark recognizes. With `LIB=openssl` it also lists those that are missing. |
| `make crypto-apis` | Writes the lists of those names again from the published packages. Uses the network. |
| `make lint`, `make fmt` | `go vet` and gofmt. |
| `make image`, `make image-test` | Builds the container image; starts it and makes a scan. |
| `make helm-test` | Checks the Helm chart against the schemas of Kubernetes, and its configuration with `chark-server`. |
| `make docs`, `make docs-serve` | Builds this site; serves it while you write. |
| `make screenshots` | Takes again the images of the web interface in this site, with Chrome. |
| `make vuln` | Known vulnerabilities in the code that chark calls. Uses the network. |
| `make lint-ci` | Checks scripts and workflows. Needs shellcheck. |
| `make release-test` | Makes a release in `dist/` without publishing it, and checks it. |
| `make proto` | Generates the gRPC code of the external plugins. |

The [architecture](concetti/architettura.md) says where things are. `CLAUDE.md` in the repository has the invariants to respect, in Italian.

## Rules of the project

- Every feature has its tests, and a task is finished when `make check` is green.
- A test does not use the Internet: git servers, vulnerability databases and identity providers are reproduced in memory.
- A new route must be in the table of the permissions in `internal/server/matrix_test.go`, for every role.
- The web interface is tested in Chrome (`go test ./internal/cli -run TestWeb`). Without Chrome the test is skipped, but not in CI.
- The SBOM and SARIF reports are checked against the official schemas.
- Code and comments are in English.

To check a report made by chark:

```sh
CHARK_VALIDATE_CDX=$PWD/bom.json go test ./plugins/report/cyclonedx -run TestValidateFile
CHARK_VALIDATE_SPDX=$PWD/bom.spdx.json go test ./plugins/report/spdx -run TestValidateFile
CHARK_VALIDATE_SARIF=$PWD/chark.sarif go test ./plugins/report/sarif -run TestValidateFile
```

## CI and releases { #release }

`.github/workflows/ci.yml` runs all of this at every push, one machine for each target, and every Monday, because vulnerabilities are published also when the code does not change.

To publish a version:

1. In `CHANGELOG.md` rename "Unreleased" to `## 0.1.0 (2027-01-15)`, and merge it into `master`. Write the same version in `appVersion` of `deploy/helm/chark/Chart.yaml`.
2. `git tag -a v0.1.0 -m v0.1.0 && git push origin v0.1.0`.
3. The workflow repeats the CI, publishes the image, and prepares a **draft** with archives, SBOM and signatures.
4. Check the draft and publish it. Only the image is public before this step.

`v0.1.0-rc.1` makes a pre-release, which does not become `latest`. A published tag is never moved: a mistake is corrected with a new version.

## This documentation

The pages are in `docs/content`: `page.md` is in English, `page.it.md` in Italian. A push on `master` publishes them. The tests fail if a command, a route of the API or a key of the configuration is missing from the reference pages, in either language. `docs/README.md` has the details.

## License

Apache License 2.0.
