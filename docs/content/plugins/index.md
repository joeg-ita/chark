---
title: "Built-in plugins: ecosystems, crypto detectors, formats"
description: "The plugins of chark, one for each ecosystem, crypto detector, analyzer and report format, with their options and which ones are on by default."
---

# Built-in plugins

Every ecosystem, detector and format is a plugin. `chark plugin list` shows those of your server and whether they are active.

| Plugin | Kind | What it does |
|---|---|---|
| `dir`, `file` | source | Open a directory or a file. |
| `java`, `go`, `python`, `npm`, `dotnet`, `cpp`, `php`, `rust`, `ruby`, `dart`, `cocoapods`, `swift`, `hex`, `github-actions` | cataloger | Find the [components](../guida/scansioni.md#ecosystems). |
| `os-packages` | cataloger | Reads the packages of the [Linux distributions](../guida/scansioni.md#images). |
| `java-crypto`, `go-crypto`, `source-crypto`, `key-material`, `crypto-config` | crypto detector | Find the [cryptography](../guida/crittografia.md). |
| `crypto-libraries` | analyzer | Adds the algorithms offered by known libraries. |
| `go-reachability` | cataloger, analyzer | Looks for the [vulnerable functions](../guida/vex.md#go) in Go binaries. |
| `pqc` | analyzer, reporter | [Post-quantum readiness](../guida/post-quantum.md) and plan. |
| `table`, `native`, `cyclonedx`, `spdx`, `sarif`, `openvex`, `html` | reporter | Write the [reports](../guida/report.md). |

## Options

They go under `plugins.<name>` in `chark-server.yml`. An unknown key is an error.

| Key | Default | Meaning |
|---|---|---|
| `<any>.enabled` | `true` | Turns the plugin on or off. |
| `java.groups` | | groupId of the jars without metadata, by name: `{"acme-*": com.acme}`. |
| `java.include_test_scope` | `true` | Lists the test dependencies of `pom.xml` too, with the scope `excluded`. |
| `java.central_lookup` | `false` | Looks for them by SHA-1 on Maven Central. **Uses the network.** |
| `java.central_url` | Maven Central | Address of a mirror. |
| `java.resolve_transitive` | `false` | Adds the dependencies of the dependencies of `pom.xml`, reading their POMs. **Uses the network.** |
| `java.repository_url` | Maven Central | Maven repository where to read them. |
| `npm.include_dev`, `php.include_dev` | `true` | Lists the development dependencies too, with the scope `excluded`. |
| `python.include_unpinned` | `true` | Lists the requirements without an exact version too. |
| `key-material.keystore_passwords` | | Passwords to try on the keystores. |
| `source-crypto.dependencies` | `false` | Reads the copies of the dependencies too. |
| `source-crypto.tests` | `false` | Reads the tests too. |
| `source-crypto.max_size` | `8388608` | Bytes of the longest file read; the others give a warning. Up to 256 MiB. |
| `pqc.profiles` | `[nist-ir8547, eu-pqc-roadmap]` | Profiles applied if the scan names none. |
| `pqc.profile_files` | | Files with [profiles of your own](../guida/post-quantum.md). |
| `cyclonedx.spec_version` | `"1.7"` | `"1.6"` for the tools that do not read 1.7 yet. |

A project can turn off some of the active plugins, not turn on others:

```sh
chark project update shop --disable-plugin npm
```

## More plugins

[Write one](scrivere.md) in Go and compile it into chark, or keep it as an [external program](esterni.md).
