---
title: "Generate an SBOM and CBOM without installing a server"
description: "Scan a jar, a repository or a container image with one command or with Docker: SBOM, CBOM and post-quantum plan, without a database or an account."
---

# Try it without installing

`chark-server try` scans once and writes the reports. It needs no database, account or server, and leaves nothing behind but the files you ask for.

```sh
chark-server try shop.war
chark-server try ./my-repo -f html=report.html -f cyclonedx-json=bom.json
chark-server try ./my-repo -f pqc --profile nist-ir8547,cnsa2
chark-server try docker://alpine:3.20
chark-server try https://github.com/pyca/pynacl
```

The program is in the [release](../operazioni/installazione.md#releases) for Linux and macOS, or comes from `make build`. With Docker there is nothing to install:

```sh
docker run --rm -v "$PWD:/src:ro" ghcr.io/joeg-ita/chark-server try /src
docker run --rm -v "$PWD:/src:ro" ghcr.io/joeg-ita/chark-server try /src -f html > report.html
```

!!! note "From the next release"
    `try` is not in version 0.3.0. Until the next one, build it from the sources.

For a directory or a file nothing leaves your machine: `docker run --network none` works too. A repository and an image are downloaded from where they are.

## The vulnerabilities

Without `--vulns` they are not looked for, and the last line on the terminal says so. With it, chark finds the components, then downloads the public advisories of their ecosystems, compares them here and forgets them:

```sh
chark-server try ./my-repo --vulns
```

- The sources see which ecosystems you use, never which packages.
- Every run downloads again. At the end of 2026 that is 4 MB for Rust, 11 for Maven, 13 for Go, 39 for PyPI, 96 for Debian and 226 for npm, and 3 more in any case. npm takes about a minute.
- The NVD is left out. A few vulnerabilities have no severity because of it, and the C and C++ packages of Conan and vcpkg are reported as not checked.

## What takes a server

| | `try` | [Server](../avvio-rapido.md) |
|---|:-:|:-:|
| Components, cryptography, post-quantum plan, every report format | ✅ | ✅ |
| Vulnerabilities | with `--vulns` | ✅ |
| Scans that stay, [comparisons](confronto.md), [search](ricerca.md), [who trusts whom](fiducia.md) | | ✅ |
| [Policies](policy.md), `--fail-on`, [VEX](vex.md), [context](contesto.md) | | ✅ |
| [Web interface](web.md), projects, roles, notifications | | ✅ |

So `try` is not for a pipeline: it exits with `0` whatever it finds, and with `2` if it could not scan.

## Options

| Option | Meaning |
|---|---|
| `-f FORMAT[=FILE]` | A [format](report.md), repeatable. Default: `table`. |
| `-o DIR` | Directory for the files of `-f`. |
| `--profile ID` | [Profiles](post-quantum.md) for post-quantum cryptography. |
| `--vulns` | Looks for the vulnerabilities too. |
| `--name NAME` | Name of what is scanned: with Docker it would be `src`. |
| `--exclude GLOB` | Paths not to scan, repeatable. |
| `--ref REF`, `--platform OS/ARCH` | Of the repository, of the image. |
| `-c FILE` | A [configuration](../operazioni/configurazione.md) of the server, for the limits, the plugins and the private hosts. |

A `chark-server.yml` in the current directory is ignored, unlike with `serve`: it may belong to what you are scanning, and a configuration can start programs.
