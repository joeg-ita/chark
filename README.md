# chark

**SBOM, CBOM, vulnerabilities and post-quantum readiness of the artifact you actually ship.**

chark is a scanner, written in Go, for codebases and built artifacts: jar, war, ear and fat jars nested at any depth, Python wheels, Go and Rust binaries, tarballs, zips and container images. It covers Java, JavaScript, TypeScript, Python, C#, C/C++, PHP, Go, Rust, Ruby, Dart, Swift, Objective-C and Elixir ([what is read](docs/content/guida/scansioni.md#ecosystems)). It builds one graph of components, crypto assets and vulnerabilities, and writes standard reports from it: CycloneDX 1.7 (SBOM and CBOM), SPDX 2.3, SARIF 2.1.0, OpenVEX, a post-quantum migration plan and an HTML report.

It is made of an API server, `chark-server`, that runs the scans and manages projects, users and credentials, and of a small client, `chark`.

**Documentation: <https://joeg-ita.github.io/chark/>** ([in italiano](https://joeg-ita.github.io/chark/it/)). The sources are in [docs/content](docs/content).

## Why chark

Most scanners do either software composition (Trivy, Grype, OSV-Scanner) or cryptographic inventory (CBOMkit and the new CNSA 2.0 scanners). chark aims to do both in one pass on the compiled artifact, linking each algorithm to the library that provides it and to that library's vulnerabilities, and telling you which upgrade enables post-quantum algorithms.

An inventory is only the beginning. chark also answers what comes next:

| | |
|---|---|
| What changes if I upgrade? Which is the lowest version that is enough? | [`chark simulate`](https://joeg-ita.github.io/chark/guida/simulazione/) |
| Which applications share this key, and in which order do I replace it? | [`chark trust`](https://joeg-ita.github.io/chark/guida/fiducia/) |
| What is urgent, knowing how long my data must stay secret? | [`chark context`](https://joeg-ita.github.io/chark/guida/contesto/) |
| Where do we use RSA, in all the projects? | [`chark search crypto`](https://joeg-ita.github.io/chark/guida/ricerca/#crypto) |

## Quick start

To see what it finds, without a server, a database or an account ([more](docs/content/guida/prova.md)):

```sh
make build
bin/chark-server try app.war                             # nothing leaves this machine
bin/chark-server try . --vulns -f html=report.html       # downloads the public advisories it needs
```

To use it every day there is the server, which needs PostgreSQL 16 or later:

```sh
make build
export CHARK_DATABASE_URL=postgres://chark:...@localhost/chark
bin/chark-server config init                             # commented chark-server.yml: set data_dir
bin/chark-server admin create alice                      # asks for the password
bin/chark-server vulndb update                           # about 750 MB the first time
bin/chark-server serve                                   # http://127.0.0.1:8080
```

An administrator creates a project and a key for it:

```sh
export CHARK_SERVER=http://127.0.0.1:8080
bin/chark login -u alice
bin/chark project create web
bin/chark -p web key create ci                           # shown only once
```

Then, with a session or with the key in `CHARK_API_KEY`:

```sh
bin/chark scan app.ear                                   # table on stdout
bin/chark sbom app.ear > bom.json                        # CycloneDX 1.7 JSON
bin/chark cbom app.ear > cbom.json                       # only the cryptography, CycloneDX 1.7 JSON
bin/chark pqc app.ear --profile nist-ir8547,cnsa2         # what to migrate, and until when
bin/chark scan ./my-repo -o out \
  -f cyclonedx-json=bom.json -f spdx-json=bom.spdx.json -f chark-json=scan.json
bin/chark scan https://github.com/joeg-ita/chark --ref master    # cloned by the server
bin/chark scan docker://alpine:3.20                      # image downloaded by the server
bin/chark target list                                    # what the project contains, with the last scans
bin/chark report SCAN_ID -f cyclonedx-xml                # render again, without scanning
bin/chark scan app.ear --fail-on high -f sarif=chark.sarif       # for a pipeline
bin/chark scan app.ear --policy                          # with the policies of the project
bin/chark diff OLD_SCAN NEW_SCAN --fail-on high          # only what is new
```

Exit codes: `0` success, `1` a violation of `--fail-on` or of a policy, `2` error.

## What it does

| | |
|---|---|
| SBOM of jars, wars, ears, wheels, Go binaries and lock files | [Read more](https://joeg-ita.github.io/chark/guida/scansioni/) |
| Container images, with the packages of the distribution | [Read more](https://joeg-ita.github.io/chark/guida/scansioni/#images) |
| CBOM from bytecode, source code, binaries, keys and configurations | [Read more](https://joeg-ita.github.io/chark/guida/crittografia/) |
| Post-quantum plan with the NIST, EU, BSI and CNSA 2.0 deadlines | [Read more](https://joeg-ita.github.io/chark/guida/post-quantum/) |
| Vulnerabilities from a local copy of OSV, KEV, EPSS, NVD and EUVD | [Read more](https://joeg-ita.github.io/chark/guida/vulnerabilita/) |
| Reachability in Go binaries, and OpenVEX documents | [Read more](https://joeg-ita.github.io/chark/guida/vex/) |
| Policies in Rego, of the project and of the server, with exceptions, and comparison of releases | [Read more](https://joeg-ita.github.io/chark/guida/policy/) |
| Web interface | [Read more](https://joeg-ita.github.io/chark/guida/web/) |
| Projects, roles, API keys, OIDC, LDAP, groups, audit | [Read more](https://joeg-ita.github.io/chark/guida/progetti/) |
| Built-in and external plugins | [Read more](https://joeg-ita.github.io/chark/plugins/) |
| Accuracy, measured on open source projects | [Read more](https://joeg-ita.github.io/chark/concetti/accuratezza/) |
| Installation, with Docker Compose, on Kubernetes or as a program | [Read more](https://joeg-ita.github.io/chark/operazioni/installazione/) |
| Security model, and what it does not cover | [Read more](https://joeg-ita.github.io/chark/operazioni/sicurezza/) |

## Development

```sh
make db-up    # PostgreSQL for the tests, in a container (docker or podman)
make check    # lint, tests, race detector and an 80% coverage threshold per package
make docs     # the documentation site, see docs/README.md
```

See [Development](https://joeg-ita.github.io/chark/sviluppo/).

[CONTRIBUTING.md](CONTRIBUTING.md) says how to propose a change, [SECURITY.md](SECURITY.md) how to report a vulnerability.

## License

Apache License 2.0, see [LICENSE](LICENSE).
