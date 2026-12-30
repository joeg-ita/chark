# Accuracy

How well chark finds what is in an artifact, measured against [Syft](https://github.com/anchore/syft), the most used open source generator of SBOMs. A scanner should show its numbers, including those that are not good.

!!! note "When"
    December 2026, chark before its first version and Syft 1.58.0, both with their defaults and without the network.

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

Five known projects, one for each language, chosen because they use much cryptography. The reference is the list of the families of algorithms (AES, RSA, SHA-2…) that the code of the project asks for, written by reading the sources, without the tests. The table says how many of them each tool found.

| Project | Families | chark | CBOMkit | cdxgen |
|---|--:|--:|--:|--:|
| Java: Nimbus JOSE+JWT 10.11.1 | 11 | 11 | 7 | 5 |
| Go: age 1.4.0 | 9 | 9 | 4 | 5 |
| Python: Paramiko `e930732` | 14 | 13 | 2 | 4 |
| JavaScript: ssh2 `0bd8191` | 20 | 20 | not supported | 8 |
| C#: SSH.NET 2026.0.1 | 17 | 17 | 9 | 7 |

[CBOMkit](https://github.com/cbomkit/cbomkit) 3.0.0-beta.3 has the engine of the Sonar Cryptography plugin, here built also for Go. [cdxgen](https://github.com/cdxgen/cdxgen) 13.12 is the official image. Both read the sources; chark the jar of Nimbus, the program of age and the sources of the other three. CBOMkit-theia looks for certificates, keys and configurations, not for calls: it does not belong in the table.

**These figures favor chark.** Before the comparison it found 7 families of 11 in Nimbus and none in the last three projects: the rules for the source code were written afterwards, looking at these five too. Expect less in a new project.

- **Ten other projects**, read after the rules were written and without a reference (Authlib, Borg, jose, xml-crypto, OpenPGP.js, JWT.NET, NAPS2, net-ssh, rage, lcobucci/jwt): where they call a library directly, chark finds the algorithms. Some gaps that they showed were closed. It still misses a part of what goes from a file to another: in OpenPGP.js the library itself comes from a function of another file, and in jose the names come from what the functions return. It also misses the Cython code of Borg, and what a project implements by itself.
- **JavaScript**: in ssh2 nearly all the names come from tables in the same file as the call. chark reports the call as chosen at run time, and the names as candidates.
- **Python**: in Paramiko it misses Diffie-Hellman, computed with `pow()`.
- **Java**: the column of chark is the jar; from the sources it finds the same 11 families. No other tool finds X25519 and ChaCha20, that Nimbus asks of Tink, nor PBKDF2, whose name is composed at run time.
- **Go**: the binary also has the code of the libraries. chark reports ten more families, such as DES and RC4, that are linked but that age does not ask for.
- **Mistakes of the others**: in Paramiko CBOMkit takes the generation of an ML-KEM key for X448, Ed448 and Ed25519. The two families that it gets only in this way are not counted. In SSH.NET cdxgen reports DES and RC4 at the lines that use Triple DES.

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
- in Java and Go few libraries other than those of the platform were recognized.

## Limits

- It is a small sample, chosen by the authors of chark. NuGet and Gradle lock files were not compared.
- It does not measure the vulnerabilities. For the cryptography there is one project for each language.
- Container images are not in these measures. On four of them (Alpine, Debian, Python, UBI 9) chark found every vulnerability that Grype found in the packages of Debian and Alpine with the data of the distribution; of the 464 of an old UBI 9 it did not find the 132 [without a correction](../guida/vulnerabilita.md#distributions).
