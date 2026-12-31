---
title: "Accuracy: chark compared with Syft, CBOMkit and cdxgen"
description: "SBOM accuracy measured against Syft, and cryptography found in 19 open source projects compared with CBOMkit and cdxgen, mistakes and limits included."
---

# Accuracy

How well chark finds what is in an artifact, measured against [Syft](https://github.com/anchore/syft), the most used open source generator of SBOMs. A scanner should show its numbers, including those that are not good.

!!! note "When"
    December 2026, chark before its first version and Syft 1.58.0, both with their defaults and without the network. The cryptography was measured again before version 0.3.0.

## Java applications { #java }

A jar does not always say which library it is: the `groupId` is missing when the build is not made with Maven. An identity that is wrong is worse than a missing one, because its vulnerabilities are looked for under another name and nobody notices.

The check does not depend on either tool: an identity is right if Maven Central has, at those coordinates, a file with the same SHA-1.

| Application | Libraries | | Confirmed | Wrong | Not verifiable | Not identified |
|---|--:|---|--:|--:|--:|--:|
| Jenkins 2.479.1 and kafka-ui 0.7.2 | 290 | chark | 232 | 0 | 46 | 12 |
| | | Syft | 215 | 18 | 56 | 1 |

- **Wrong**: Central confirms the other tool.
- **Not verifiable**: Central confirms neither. Nearly all are published elsewhere, such as the libraries of Jenkins and Confluent. For chark at least five are mistakes: four `swagger-*-jakarta`, that lose the end of the name, and `jbcrypt`.
- **Not identified**: chark says that it does not know the `groupId`, and that the library was not checked for vulnerabilities.

These two applications were chosen after the corrections below, and were not used to make them. On the previous two, Spring Cloud Skipper 2.11.5 and Kafdrop 4.0.2, the first measure was even: 340 right for chark and 342 for Syft, out of 400.

If an identity is missing, [`groups`](../operazioni/configurazione.md) in the plugin `java` adds the ones of your company, and `central_lookup` looks for them by SHA-1.

## Lock files and binaries { #locks }

On 20 lock files and programs of known projects (React, Jest, Vite, Vue, Mastodon, Rails, uv, Poetry, Prometheus and others) the two lists are the same, except for deliberate choices:

| Case | chark | Syft |
|---|---|---|
| Development dependencies | Listed, with the scope `excluded` | Left out for npm, PHP and others |
| The packages of the project itself | Left out | Listed |
| Rust binaries without `cargo-auditable` | The crates named in the messages: 19 in ripgrep | None |
| Python wheels not installed | Read | Not read in a directory |

## Cryptography { #cryptography }

Nineteen open source projects, whose sources each tool read on 30 December 2026. The reference is the list of the families of algorithms (AES, RSA, SHA-2…) that the code of the project asks for, written by reading the sources, without the tests, before any tool ran. The table says how many of them each tool found.

| Project | Families | chark | CBOMkit | cdxgen |
|---|--:|--:|--:|--:|
| Java: cryptomator `ba97d53` | 4 | 4 | 1 | 1 |
| Java: Aegis `d5b5246` | 8 | 8 | 6 | 4 |
| Go: rclone `a57c379` | 15 | 13 | – | 2 |
| Go: kopia `3d1d8ae` | 11 | 11 | – | 8 |
| Python: algo `f713ef1` | 1 | 1 | 0 | 0 |
| Python: local-deep-research `a3daa71` | 5 | 5 | not finished | 0 |
| JavaScript: gun `6f6a9cd` | 7 | 7 | – | 2 |
| TypeScript: tutanota `da270cf` | 13 | 12 | – | 3 |
| C#: Masuit.Tools `4831a0e` | 8 | 8 | 8 | 6 |
| C#: jose-jwt `4ab9c46` | 9 | 9 | 8 | 7 |
| Kotlin: android-sms-gateway `91fa8a4` | 6 | 6 | – | 0 |
| PHP: TeamPass `b7a2a0c` | 9 | 9 | – | 0 |
| Ruby: backup `86c9b07` | 3 | 1 | – | 1 |
| Rust: ockam `0435d8d` | 6 | 6 | – | 0 |
| C: minizip-ng `e980911` | 5 | 4 | – | 3 |
| C++: securefs `09c0f38` | 9 | 9 | – | 0 |
| Swift: adamant-iOS `515742a` | 11 | 11 | – | 1 |
| Dart: syphon `05ef8d4` | 5 | 5 | – | 0 |
| Elixir: cloak `9a3d10c` | 1 | 1 | – | 0 |
| **All** | **136** | **130** | | **38** |
| **The five that CBOMkit read** | **30** | **30** | **23** | **18** |

A dash is a language that the version of CBOMkit used here does not read.

**How the projects were chosen.** The rule was fixed before the scans: the projects of GitHub with the topic `encryption` and the most stars, two for the languages that the other tools read too, one for the others. Left out: the projects already used to write the rules, the libraries of cryptography, the repositories over 300 MB and those that call no library of cryptography. The projects read for version 0.2.0 were not all written down, so one of these may have been among them.

**The version of chark** is the one before the corrections that this comparison suggested. With them it finds 132 families.

What each tool reads, and which one to choose: [CBOM tools compared](../howto/cbom-tools.md).

### What chark misses { #crypto-missed }

- **rclone**: Whirlpool, from a library that was not known (now it is), and SRP, that the project implements by itself.
- **tutanota**: bcrypt, a copy of the code in a JavaScript file.
- **backup**: AES and PBKDF2, that are arguments of the `openssl` command.
- **minizip-ng**: PBKDF2, that the project implements by itself (now it is found).
- **One mistake**: in jose-jwt it took for bcrypt a class named `BCrypt`, that calls the API of Windows with that name. It is corrected.

### The conditions of the others { #crypto-others }

- **[CBOMkit](https://github.com/cbomkit/cbomkit)**: `cbomkit-action` 2.4.0, that has the engine of the Sonar Cryptography plugin, without the network. The Java projects were not built, and this engine needs the build to know the types: with it, it may find more. On local-deep-research it ended the 5 GB of memory. Its engine for Go is not in the action.
- **[cdxgen](https://github.com/cdxgen/cdxgen)**: the official image 13.12.0, without the network and with 4.5 GB of memory. The figure joins the results of `cbom` and of `cdxgen --include-crypto`. The two Go projects were read again with the network, because its analysis of Go needs the dependencies: the figures are those. On rclone that analysis did not finish. On local-deep-research and TeamPass it was stopped after 8 minutes. cdxgen leaves out on purpose the algorithms that have no known OID, and its documentation promises to read the algorithms in the code only for some languages.
- **Mistakes of the others**: cdxgen reports RC4 at two lines of Masuit.Tools that use DES, and DSA at two lines of the tests of jose-jwt that use ML-DSA.

### How much to trust these figures { #crypto-trust }

- The authors of chark wrote the reference. After the scans three entries were corrected by reading the code again: bcrypt in TeamPass, that is only in its tests, and ChaCha20 and BLAKE2 in ockam, behind an option that the project refuses to compile, were removed; AES in adamant-iOS was added, because chark had found it. All of them favor chark: with the first reference it has 129 of 138.
- The families that are doubtful, such as those that are only in a copy of a library or in a help text, count for nobody.
- A family counts once for each project, however many calls there are. The table does not say if the mode, the size of the key or the line are right.
- In a private project, with libraries that few people use, expect less.

The [next measure](https://github.com/joeg-ita/chark/tree/master/benchmark) is ready to begin, with rules that remove these weaknesses: the projects are drawn, what a tool reports by mistake counts too, and the reference is written by somebody who does not work on any of the tools. That person is still missing: is it you?

## What the comparison corrected { #corrections }

These defects of chark were found by this work, and each has now a test:

- a `package-lock.json` of version 2 or 3 was not read if a package had dependencies, which is nearly always;
- the executable jars of Spring Boot, that begin with a script, were skipped;
- in `pnpm-lock.yaml`, the names with a `_` were wrong;
- a jar with only one library inside could take the identity of that library;
- groups taken from the manifest were wrong for libraries such as `jna`, `caffeine` and `tomcat-embed-core`;
- a scan did not say, without `-v`, that something had not been read;
- the inventory of the cryptography of a Python, JavaScript or C# project was empty, and nothing said that the code had not been analyzed: now the code is read;
- in Java the classes of Tink, and the names composed at run time such as `"PBKDF2With" + …`, were not recognized;
- in Java and Go few libraries other than those of the platform were recognized;
- a C# class named `BCrypt` that calls the API of Windows was taken for the hash of the passwords.

## Limits

- It is a small sample, chosen by the authors of chark. NuGet and Gradle lock files were not compared.
- It does not measure the vulnerabilities. For the cryptography there are one or two projects for each language.
- Container images are not in these measures. On four of them (Alpine, Debian, Python, UBI 9) chark found every vulnerability that Grype found in the packages of Debian and Alpine with the data of the distribution; of the 464 of an old UBI 9 it did not find the 132 [without a correction](../guida/vulnerabilita.md#distributions).
