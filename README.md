# chark

**SBOM, CBOM, vulnerabilities and post-quantum readiness of the artifact you actually ship.**

chark is a scanner, written in Go, for codebases and built artifacts: jar, war, ear and fat jars nested at any depth, Python wheels, Go binaries, tarballs and zips. It builds one graph of components, crypto assets and vulnerabilities, and writes standard reports from it: CycloneDX 1.7 (SBOM and CBOM), SPDX 2.3, SARIF 2.1.0, OpenVEX, a post-quantum migration plan and an HTML report.

It is made of an API server, `chark-server`, that runs the scans and manages projects, users and credentials, and of a small client, `chark`.

> Status: milestones **M0** (engine, plugins), **M1** (SBOM), **M2** (vulnerabilities), **M3** (CBOM), **M4** (post-quantum readiness), **M5** (policies, VEX, comparisons, external plugins) and **S0–S6** (server and client) are done. See [the roadmap](docs/architettura.md#9-roadmap) and the [market analysis](docs/analisi-mercato.md) that motivates it.

## Why chark

Most scanners do either software composition (Trivy, Grype, OSV-Scanner) or cryptographic inventory (CBOMkit and the new CNSA 2.0 scanners). chark aims to do both in one pass on the compiled artifact, linking each algorithm to the library that provides it and to that library's vulnerabilities, and telling you which upgrade enables post-quantum algorithms.

## Quick start

The server needs PostgreSQL 16 or later:

```sh
make build
export CHARK_DATABASE_URL=postgres://chark:...@localhost/chark
bin/chark-server config init                             # commented chark-server.yml: set data_dir
bin/chark-server admin create alice                      # asks for the password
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
bin/chark target list                                    # what the project contains, with the last scans
bin/chark report SCAN_ID -f cyclonedx-xml                # render again, without scanning
bin/chark scan app.ear --fail-on high -f sarif=chark.sarif       # for a pipeline
bin/chark scan app.ear --policy                          # with the policies of the project
bin/chark diff OLD_SCAN NEW_SCAN --fail-on high          # only what is new
```

Exit codes: `0` success, `1` a violation of `--fail-on` or of a policy, `2` error.

## What it finds today

| Plugin | Inputs |
|---|---|
| `java` | jar, war, ear, sar, hpi/jpi, aar nested at any level; jars shaded into fat jars (one component per embedded `pom.properties`); `MANIFEST.MF`; `pom.xml` with property and dependencyManagement resolution; `gradle.lockfile`. Archives without Maven metadata get their groupId from a curated table (BouncyCastle, Tink, Spring, ...), extendable in `chark-server.yml`, or are looked up by SHA-1 on Maven Central with `java: {central_lookup: true}`; libraries copied under another package (`io.grpc.netty.shaded.io.netty`) are recognized |
| `go` | build information of Go binaries (ELF, PE, Mach-O: modules, replacements, standard library version, build settings); `go.mod` |
| `python` | `*.dist-info/METADATA` and `*.egg-info/PKG-INFO` (also inside wheels), `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock` |
| `npm` | `package-lock.json` v1–v3, `npm-shrinkwrap.json` |

Every component carries its full location (`app.ear!/web.war!/WEB-INF/lib/x.jar`), how it was identified and with what confidence, and its hashes. "Contains" and "depends on" relationships become the CycloneDX dependency graph and SPDX relationships.

The visit is a single pass with bounded parallelism. Nested archives are opened under limits on depth, size and total decompressed bytes, which protect against zip bombs; unsafe entry names and links in archives are ignored.

## Vulnerabilities

`chark-server vulndb update` copies the public databases into PostgreSQL: OSV (which includes the GitHub, Go and PyPA advisories) for Maven, Go, PyPI and npm, the CISA catalog of exploited vulnerabilities (KEV), the EPSS scores, the ratings of the NVD and the identifiers of the European database (EUVD). With `vulndb.update_every` the server does it by itself, as in `deploy/chark-server.yml`; it is off by default. Scans compare components with the local copy and never use the network for it.

- Advisories about the same vulnerability are merged, with the CVE as ID. The severity is the highest that a source declares, or that of the CVSS score; when no advisory gives one, which is common for Go, it is that of the NVD, and the reports say so. The NVD never decides whether a component is affected.
- `--fail-on critical|high|medium|low|unknown|kev` exits with 1 when something reaches the threshold. Development dependencies do not count. If the server has no data for an ecosystem of the target it exits with 2 instead of passing.
- A component without an exact version (`flask>=2`, most relocated libraries) cannot be compared: the reports say how many there are.
- `--as-of 2026-12-31` compares with what the server knew at the end of that day. The history starts with the first update of a server with this feature, and does not have the EPSS scores.

### Is the vulnerable code there?

The match is on the module. For Go binaries chark also looks for the vulnerable functions that the Go database names: if the linker left none of them in the program, the component is reported as `not_affected`, with the reason. If they are there the program *could* call them: chark does not follow the calls. It works on stripped binaries too; source code and the other languages are not covered.

What people know goes in OpenVEX documents, stored in the project and applied to the next scans:

```sh
bin/chark report SCAN_ID -f openvex-json > triage.json    # a draft to edit
bin/chark vex set triage triage.json
```

What is not affected stays in the reports with its justification, and does not count for `--fail-on`. A statement does not overrule a vulnerable function found in the binary.

### Servers without the Internet

```sh
chark-server vulndb keygen snapshot.key                   # once: snapshot.key is secret, snapshot.key.pub is not
chark-server vulndb export --key snapshot.key vulns.gz    # writes vulns.gz and vulns.gz.sig
chark-server vulndb import --key snapshot.key.pub vulns.gz # on the other server
```

A snapshot has two signatures, Ed25519 and ML-DSA-65 (post-quantum), and both must be valid. Data older than that of the server is skipped, unless `--force`.

## Policies

A policy says when a scan is acceptable, in [Rego](https://www.openpolicyagent.org/docs/policy-language). It has the package `chark` and the rules `deny` and `warn`, sets of messages; the input is the scan, as in the format `chark-json`:

```rego
package chark

deny contains msg if {
	some v in input.vulnerabilities
	v.exploited
	msg := sprintf("%s is known to be exploited", [v.id])
}
```

```sh
bin/chark policy check SCAN_ID --file release.rego        # try it, without saving
bin/chark policy set release release.rego                 # then scan --policy, report --policy
```

[release.rego](docs/examples/policies/release.rego) is a complete example: severity, exploited vulnerabilities, expired certificates, missing data. The server evaluates the policies, without network and with a limit of 10 seconds each. A policy that fails, or a project without policies, is an error (exit code 2) and never an approval.

## Cryptography

Every scan also makes an inventory of the cryptography: it is in the CycloneDX reports together with the components, and alone in the formats `cbom-json` and `cbom-xml`.

| Plugin | Finds |
|---|---|
| `java-crypto` | what compiled classes ask of the Java API (`Cipher.getInstance`, `Signature`, `KeyPairGenerator.initialize`, `SSLContext`, enabled protocols and suites) and the Bouncy Castle classes they create. Names are followed through variables, fields, branches and methods of the same class; if a name is only known at run time, the report says so |
| `go-crypto` | the cryptographic functions linked in Go binaries, also stripped ones |
| `key-material` | certificates, public and private keys and keystores: PEM, DER, OpenSSH, PKCS #12, JKS, JCEKS. Keystores are tried with an empty password, `changeit` and those in `keystore_passwords`. The value of a key is never in a report |
| `crypto-config` | TLS and SSH settings of OpenSSH, OpenSSL, nginx, Apache, HAProxy, Tomcat, and of properties and YAML files |
| `crypto-libraries` | the algorithms that the version of a known library offers (Bouncy Castle, Conscrypt, Tink, pyca/cryptography, ...) |

Two relationships are kept apart: a component **uses** an algorithm if there is evidence in a file, and **provides** it if its code is there. An algorithm that is only provided is counted, not listed, in the table.

What to know when reading the result:

- A Go program with `crypto/tls` contains most of the standard library's algorithms, old ones included: "linked in the binary" does not mean that they are ever executed.
- Source code is not analyzed, only what is compiled. Python and JavaScript are covered through their libraries.
- A name passed between classes, or read from a file, is reported as chosen at run time. Cipher strings such as `HIGH` are not expanded.
- `.p7b` and BKS files are not read.

## Post-quantum readiness

`chark pqc` turns the inventory into a plan: which components use cryptography that a quantum computer breaks, until when it is allowed, what replaces it, and which library upgrade or platform offers the replacement. `chark report SCAN_ID -f pqc --profile ID` applies other profiles to a scan already made. The plan is also in the format `html`, a single file without scripts, and the verdicts are properties of the assets in CycloneDX.

| Profile | Dates for quantum-vulnerable algorithms |
|---|---|
| `nist-ir8547` (default) | deprecated after 2030, disallowed after 2035, whatever the size of the key |
| `eu-pqc-roadmap` (default) | medium risk: 2035; key establishment is deprecated after 2030, the date for data confidential for ten years or more |
| `eu-pqc-high-risk` | 2030 |
| `bsi-tr-02102` | 2031 to establish keys, 2035 for signatures, 2029 for DSA |
| `cnsa2` | new acquisitions from 2027, everything by 2031; only the largest parameters |

The rules are [data](internal/pqc/profiles), each with its source and the day it was checked. A server can add its own, or replace one, and choose the default ones:

```yaml
plugins:
  pqc:
    profiles: [nist-ir8547, acme]
    profile_files: [/etc/chark/acme.yaml]
```

What to know when reading the plan:

- The profiles are a reading of the documents, not legal advice. `cnsa2` was checked on extracts of the NSA document and on secondary sources, because the document could not be downloaded; there is no profile for ANSSI for the same reason.
- An RSA or EC key can sign or establish keys: if the code does not say which, the nearest date counts.
- What is only linked in a Go binary is apart, because nothing shows that it runs. An algorithm chosen at run time is "unknown", not "safe".
- With TLS 1.3 and SSH the key exchange is negotiated: without a configuration that names the groups, the plan says that it is not known.

## Server and client

- The API is described by `/api/v1/openapi.json`; [the specification](docs/server.md) is in Italian.
- A project contains any number of targets: git repositories and artifacts, each with its own scans. A scan goes to the target given with `--target`, or to one named after the file, directory or repository, and adds it if missing; use `--target` when the file name holds a version. `chark target create api --repo https://...` registers a repository, then `chark scan --target api` scans it.
- People log in with a password or [with an identity provider](#login-with-an-identity-provider); automation uses API keys, each bound to one project with the role `scanner` or `viewer`. Every change is in an append-only audit log (`chark audit`).
- The server clones repositories over https only, and only from public addresses unless `git.private_hosts` says otherwise. For private repositories: `chark git-credential set github.com`.
- On an address that is not loopback the server wants TLS (or `insecure_http`, behind a reverse proxy), and the client refuses plain http.
- `chark config init` writes a `chark.yml` with the server, the project and the paths not to send. It never holds credentials, and an API key is not sent to a server named only by the `./chark.yml` of the directory: set `CHARK_SERVER` too.

### Login with an identity provider

Any OpenID Connect provider works: Keycloak, Entra ID, Google, Okta, Dex... Register a client there with the redirect address `http://127.0.0.1/callback` (any port; if the provider wants a fixed one, put it in `redirect_port` too), then in `chark-server.yml`:

```yaml
auth:
  oidc:
    issuer: https://id.example.com/realms/acme
    client_id: chark
    client_secret_file: /etc/chark/oidc-secret     # or CHARK_OIDC_CLIENT_SECRET; none for a public client
    username_claim: preferred_username             # or email, if the provider says that it is verified
```

```sh
bin/chark user create ada --oidc                   # who can log in; ada is the name that the provider gives
bin/chark user set-oidc bob                        # bob already exists: from now on without a password here
bin/chark login                                    # opens the browser; with --no-browser, on a machine without one
```

- The username counts only at the first login, which records the identity: from then on a new name at the provider changes nothing, and nobody else can take that user. For a person who has a new identity there, repeat `set-oidc`.
- A user with a password is never given to someone from the provider, even with the same name.
- `create_users: true` makes a user, without any role, of whoever the provider lets in: use it only with a provider that has only your people.
- Roles are given in chark; the groups of the provider are not read. Someone removed from the provider keeps an open session until it expires (`session_ttl`, 12 hours): `chark user disable` ends it at once.
- Keep an administrator with a password, for when the provider does not answer. `chark-server admin reset-password` gives one back to any user.

## Deployment

```sh
export CHARK_DB_PASSWORD=$(openssl rand -hex 24)          # keep it
docker compose -f deploy/compose.yml up -d --build
echo "$ADMIN_PASSWORD" | docker compose -f deploy/compose.yml exec -T server /chark-server admin create alice
```

The port is published only on this machine: put a reverse proxy with TLS in front of it and set `trusted_proxies`. `metrics_listen` gives Prometheus metrics on an address of its own, without authentication. `chark project update web --retention-days 90` deletes the scans 90 days after their end, including those already there.

## Plugins

A plugin is a Go value implementing one or more interfaces of [`pkg/plugin`](pkg/plugin/plugin.go): `Source`, `Cataloger`, `CryptoDetector`, `Analyzer`, `Reporter`. Built-in plugins are registered in [`internal/app`](internal/app/app.go) and configured under `plugins.<name>` in `chark-server.yml`:

```yaml
plugins:
  java:
    groups: {"acme-*": com.acme}
  npm:
    enabled: false
```

A project can disable some of them (`chark project update web --disable-plugin npm`), not enable others. [`pkg/plugin/plugintest`](pkg/plugin/plugintest/plugintest.go) builds inputs in memory to test a plugin without the engine. 

### External plugins

A plugin can also be a program of its own, with the same code: `func main() { external.Serve(myplugin.Factory) }`. [chark-plugin-composer](examples/chark-plugin-composer/main.go) is a complete example, for PHP.

```yaml
plugins:
  composer:                      # the name that the plugin gives itself
    external:
      command: /opt/chark/chark-plugin-composer
      sha256: 3b1f...            # sha256sum of the file; another one is not started
    include_dev: false           # its own options
```

The server starts it for each scan, talks to it over gRPC and gives it the files to read. It gets no environment variables, but it runs with the permissions of the server and **is not isolated**: use only programs that you trust, in files that only the administrator can change. It can be a source, a reporter, an analyzer, a cataloger or a crypto detector; the last three can be combined. A plugin made for another version of the scan format is refused.

## Development

```sh
make db-up    # PostgreSQL for the tests, in a container (docker or podman)
make check    # everything below, plus an 80% coverage threshold per package
make test     # unit tests, including schema validation of the CycloneDX and SPDX output
make race     # with the race detector
make lint     # go vet and gofmt
```

To validate a BOM produced by chark against the official schema:

```sh
CHARK_VALIDATE_CDX=bom.json go test ./plugins/report/cyclonedx -run TestValidateFile
CHARK_VALIDATE_SPDX=bom.spdx.json go test ./plugins/report/spdx -run TestValidateFile
CHARK_VALIDATE_SARIF=chark.sarif go test ./plugins/report/sarif -run TestValidateFile
```

## License

Apache License 2.0, see [LICENSE](LICENSE).
