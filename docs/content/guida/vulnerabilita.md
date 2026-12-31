---
title: "Vulnerability scanning with OSV, KEV, EPSS, NVD and EUVD"
description: "How chark matches components with OSV, CISA KEV, EPSS, NVD and EUVD, stops a pipeline with --fail-on, and declares what it could not check."
---

# Vulnerabilities

The scans compare the components with a copy of the public databases, kept in the database of the server. How to load and update it is in [Vulnerability database](../operazioni/vulndb.md).

## Sources

| Source | What it gives |
|---|---|
| **OSV** (GitHub, Go, PyPA, RustSec advisories) | Which versions are affected, for Maven, Go, PyPI, npm, NuGet, Packagist, crates.io, RubyGems, Pub (Dart), Hex (Elixir, Erlang) and the Swift packages, for the GitHub Actions, and for the packages of the [distributions](#distributions). |
| **FriendsOfPHP**, **ruby-advisory-db** | The advisories of two communities, for Composer and RubyGems. They add what OSV does not have. |
| **CISA KEV** | What is used in real attacks. |
| **EPSS** | The probability of an attack in the next 30 days. |
| **NVD** | Severity, CVSS and CWE when no advisory gives them, which is common for Go. The reports say so. For [C and C++](#cpp), also which versions are affected. |
| **EUVD** | The European identifiers, as aliases. |

Advisories about the same vulnerability are merged, with the CVE as ID; an advisory about many CVEs becomes a vulnerability for each. The severity is the highest that a source declares, or that of the CVSS score.

## C and C++ { #cpp }

The libraries of Conan and vcpkg are compared with the versions in the NVD, using a list of about 220 names kept in chark. It is less precise than the advisories of the other ecosystems:

- **Libraries not in the list** are not checked. A warning names them, and the ecosystem is `unchecked`. Build tools only give the warning.
- **CVEs without versions**: the NVD no longer analyzes them all, and for most of those of 2026 it does not say what is affected. If the text of one seems to be about your library, a warning gives its ID, up to five for each library: read those on the site of the NVD. They are not in the results and do not stop `--fail-on`.
- **Patches** of the package manager are not known: a fixed port with the old version number is still reported. An [assessment](vex.md) can say so.

## Linux distributions { #distributions }

A distribution corrects a vulnerability in the version that it already has, so chark compares its packages with what the distribution itself says, for each release:

| Distribution | Data |
|---|---|
| Debian, Alpine | On by default. Debian also says what it has not corrected; what it considers unimportant is `low`. |
| Red Hat, Rocky Linux, AlmaLinux | On by default. Only what has a correction: a vulnerability that Red Hat has not corrected yet, or never will, is not found. |
| Ubuntu, Wolfi | To be [added](../operazioni/vulndb.md): their data are large. |

A release without data, as an unstable one, is `unchecked` and a warning names it; so are the other distributions, and the packages of the RPM modules, because the advisories do not say of which stream they are. `--fail-on` exits with `2`.

## As a gate

```sh
chark scan shop.war --fail-on high     # high or critical
chark scan shop.war --fail-on kev      # known to be exploited
```

| Threshold | Exits with 1 for |
|---|---|
| `critical`, `high`, `medium`, `low` | That severity or a higher one. |
| `unknown` | Any vulnerability, also without a severity. |
| `kev` | Those in the CISA catalog, whatever their severity. |

These do not count: development dependencies, what is only in the [tests](scansioni.md#tests), and what an [assessment](vex.md) says is not affected. For richer rules, use the [policies](policy.md).

### What was not checked { #unchecked }

`--fail-on` exits with `2` if it cannot say that all is well:

- the server has no data for an ecosystem of the artifact;
- some components have no exact name or version, as those of a manifest without its lock file;
- there was no component to check at all.

A vulnerability over the threshold wins: the exit code is `1`. To accept what is missing, and be only warned, add `--allow-unchecked`:

```sh
chark scan . --fail-on high --allow-unchecked
```

## What we knew that day { #as-of }

```sh
chark scan shop.war --as-of 2026-12-31
```

It compares with what this server knew at the end of that day, and is useful to answer an audit, or to understand why a release had passed. A time in RFC 3339 works too.

The history starts at the first update of a server with this feature. EPSS scores have none, so they are left out.

## New vulnerabilities in old scans { #recheck }

A vulnerability is often published after the release that has it. When the [data of the server changes](../operazioni/vulndb.md), chark compares again the last scan of each target, without the artifact:

- **Same outcome**: only the date changes (`checked` in `chark scans show`).
- **Another outcome**: there is a new scan by `chark-server`, with the same components. The previous one stays as it was, and so does what your pipeline decided on it.

```sh
chark scans list --target shop            # BY is chark-server
chark scans show SCAN_ID                  # "recheck of" is the previous scan
chark diff PREVIOUS_ID SCAN_ID            # what is new, now exploited, or withdrawn
```

It is another outcome if a vulnerability appears or goes away, changes severity, is now used in attacks, or if an ecosystem now has data. An EPSS score alone is not. The [assessments](vex.md) of today apply. `chark scan` gives you the outcome of that moment: the recheck comes later, about ten minutes after the end of an update.

To be told about it, add a [webhook](notifiche.md).

Not checked again: the scans `--as-of` a date, those before the last one of a target, and the archived projects. If the retention of the project has deleted the last scan of a target, nothing watches it: scan it again.

!!! note "Go binaries"
    Whether the vulnerable functions are in the binary is known only by reading it. What the scan had found remains valid; for the vulnerabilities published later a warning says how many need a new scan.

## Limits

- For C and C++ only the [most common libraries](#cpp) are checked.
- The RustSec notices about abandoned crates are left out: they are not vulnerabilities.
- A component without an exact version cannot be compared: the reports say how many there are, and [`--fail-on`](#unchecked) exits with `2`.
- CocoaPods has no public database: its packages are listed, not checked.
- The match is on the package. Whether the vulnerable code is there is known only for [Go binaries](vex.md#go).
- A recheck has new data, but the components and the rules of the old scan: after an update of chark, or if the artifact changed, scan again.
