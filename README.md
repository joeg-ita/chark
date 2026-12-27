# chark

**SBOM, CBOM, vulnerabilities and post-quantum readiness of the artifact you actually ship.**

chark is a command-line scanner, written in Go, for codebases and built artifacts: jar, war, ear and fat jars nested at any depth, Python wheels, Go binaries, tarballs and zips. It builds one graph of components, crypto assets and vulnerabilities, and writes standard reports from it: CycloneDX 1.7 and SPDX 2.3 today, CBOM, VEX, SARIF and post-quantum migration plans in the next milestones.

> Status: milestones **M0** (engine, plugins, CLI) and **M1** (SBOM) are done. See [the roadmap](docs/architettura.md#9-roadmap) and the [market analysis](docs/analisi-mercato.md) that motivates it.

## Why chark

Most scanners do either software composition (Trivy, Grype, OSV-Scanner) or cryptographic inventory (CBOMkit and the new CNSA 2.0 scanners). chark aims to do both in one pass on the compiled artifact, linking each algorithm to the library that provides it and to that library's vulnerabilities, and telling you which upgrade enables post-quantum algorithms.

## Quick start

```sh
make build
bin/chark scan app.ear                                   # table on stdout
bin/chark sbom app.ear > bom.json                        # CycloneDX 1.7 JSON
bin/chark scan ./my-repo -o out \
  -f cyclonedx-json=bom.json -f spdx-json=bom.spdx.json -f chark-json=scan.json
bin/chark report out/scan.json -f cyclonedx-xml          # render again, without scanning
bin/chark plugin list
bin/chark config init                                    # commented chark.yml
```

Exit codes: `0` success, `1` policy violation (from M2), `2` error.

## What it finds today

| Plugin | Inputs |
|---|---|
| `java` | jar, war, ear, sar, hpi/jpi, aar nested at any level; jars shaded into fat jars (one component per embedded `pom.properties`); `MANIFEST.MF`; `pom.xml` with property and dependencyManagement resolution; `gradle.lockfile`. Archives without Maven metadata get their groupId from a curated table (BouncyCastle, Tink, Spring, ...), extendable in `chark.yml` |
| `go` | build information of Go binaries (ELF, PE, Mach-O: modules, replacements, standard library version, build settings); `go.mod` |
| `python` | `*.dist-info/METADATA` and `*.egg-info/PKG-INFO` (also inside wheels), `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock` |
| `npm` | `package-lock.json` v1–v3, `npm-shrinkwrap.json` |

Every component carries its full location (`app.ear!/web.war!/WEB-INF/lib/x.jar`), how it was identified and with what confidence, and its hashes. "Contains" and "depends on" relationships become the CycloneDX dependency graph and SPDX relationships.

The visit is a single pass with bounded parallelism. Nested archives are opened under limits on depth, size and total decompressed bytes, which protect against zip bombs; unsafe entry names and links in archives are ignored.

## Server (work in progress)

`chark-server` is becoming the way to run chark: an API server with projects, roles and API keys, on PostgreSQL. Administration and scans work through the API; the CLI as a client comes next (see [the specification](docs/server.md), in Italian).

```sh
export CHARK_DATABASE_URL=postgres://chark:...@localhost/chark
bin/chark-server admin create alice      # asks for the password
bin/chark-server serve                   # http://127.0.0.1:8080, API described in /api/v1/openapi.json
```

With an API key of the project (role `scanner`), a repository or a file is scanned like this:

```sh
api=http://127.0.0.1:8080/api/v1/projects/web/scans
curl -H "Authorization: Bearer $CHARK_API_KEY" --json '{"git": {"url": "https://github.com/joeg-ita/chark", "ref": "master"}}' $api
curl -H "Authorization: Bearer $CHARK_API_KEY" -F 'request={"target": "app.jar", "kind": "file"}' -F artifact=@app.jar $api
curl -H "Authorization: Bearer $CHARK_API_KEY" $api/$SCAN_ID/reports/cyclonedx-json
```

The server needs a writable `data_dir` (default `/var/lib/chark`).

## Plugins

A plugin is a Go value implementing one or more interfaces of [`pkg/plugin`](pkg/plugin/plugin.go): `Source`, `Cataloger`, `CryptoDetector`, `Analyzer`, `Reporter`. Built-in plugins are registered in [`internal/app`](internal/app/app.go) and configured under `plugins.<name>` in `chark.yml`:

```yaml
plugins:
  java:
    groups: {"acme-*": com.acme}
  npm:
    enabled: false
```

`--enable` and `--disable` override the configuration for one run. [`pkg/plugin/plugintest`](pkg/plugin/plugintest/plugintest.go) builds inputs in memory to test a plugin without the engine. External plugins as separate processes over gRPC, as in [manent](https://github.com/manent-deployer/manent), come in milestone M5.

## Development

```sh
make db-up    # PostgreSQL for the tests, in a container (docker or podman)
make check    # everything below, plus an 80% coverage threshold per package
make test     # unit tests, including schema validation of CycloneDX 1.7 and SPDX 2.3 output
make race     # with the race detector
make lint     # go vet and gofmt
```

To validate a BOM produced by chark against the official schema:

```sh
CHARK_VALIDATE_CDX=bom.json go test ./plugins/report/cyclonedx -run TestValidateFile
CHARK_VALIDATE_SPDX=bom.spdx.json go test ./plugins/report/spdx -run TestValidateFile
```

## License

Apache License 2.0, see [LICENSE](LICENSE).
