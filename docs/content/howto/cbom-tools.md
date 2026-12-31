---
title: "CBOM tools compared: CBOMkit, cdxgen and chark"
description: "Which open source tool to use for a CBOM: what CBOMkit, cdxgen and chark read, what each does better, and how many algorithms each found in 19 projects."
---

# CBOM tools compared

Three open source tools write a CBOM in CycloneDX: [CBOMkit](https://github.com/cbomkit/cbomkit), [cdxgen](https://github.com/cdxgen/cdxgen) and chark. All have the Apache 2.0 license.

!!! note "Who writes"
    This page is by the authors of chark. The features of the others come from their documentation, read on 31 December 2026. If something is wrong, [tell us](https://github.com/joeg-ita/chark/issues).

## Which one to choose

- **CBOMkit** if you already use SonarQube, because its engine is a plugin of it and shows the findings there; or if keys and certificates in many formats matter most, such as OpenPGP, JWK, WireGuard and Kubernetes secrets.
- **cdxgen** if you want one tool for many kinds of bill of materials, or to see what a program does while it runs: `tracebom` records the cryptography of a command.
- **chark** if you have the compiled artifact, or code in many languages, and want to know which library to upgrade, and what else changes with it.

They write the same format, so you can use more than one.

## What they read

| | CBOMkit | cdxgen | chark |
|---|---|---|---|
| Algorithms in the source code | Java, Python, C#; Go and C/C++ in custom builds | JavaScript, TypeScript, Java, Python, Go, Rust, Kotlin, .NET, C/C++, PHP, Ruby, Swift and Scala, with different depth | [17 languages](../guida/crittografia.md#source) |
| Algorithms in compiled Java classes | No: it does not open jars | It reads the bytecode of jars; what it finds of their cryptography was not tried | ✅ |
| Certificates and keys | ✅ the most formats | ✅ | ✅ |
| TLS and SSH settings | OpenSSL | ✅ the most programs, and Terraform and Kubernetes | [OpenSSH, OpenSSL, nginx, Apache, HAProxy, Tomcat](../guida/crittografia.md) |
| Container images | ✅ | ✅ | ✅ |
| While a program runs | | ✅ | |
| Post-quantum plan | A rule for P-256 | ✅ NIST and CNSA 2.0 | ✅ [NIST, CNSA 2.0, EU, BSI, your own](../guida/post-quantum.md) |
| Rules that stop a build | ✅ CEL | ✅ audit | ✅ [Rego](../guida/policy.md), with a server |

## How much they find

On 30 December 2026 the three tools read the source code of 19 projects, chosen by a rule fixed before. The question was which families of algorithms, such as AES or RSA, each one found:

| | CBOMkit | cdxgen | chark |
|---|--:|--:|--:|
| The 19 projects, 136 families | – | 38 | 130 |
| The five that CBOMkit read, 30 families | 23 | 18 | 30 |

Read these numbers with care:

- The authors of chark wrote the list of what there was to find.
- The Java projects were not built, and with a build CBOMkit may find more. cdxgen did not finish on some projects, and the version tried left out on purpose the algorithms without a known OID.
- The versions were `cbomkit-action` 2.4.0 and cdxgen 13.12.0. The version 3 of CBOMkit, now in beta, was not tried.
- Certificates, keys and settings were not measured: there the others may do better.

The tools ran without the network, but for the Go projects with cdxgen, and with about 5 GB of memory. The projects, the rule that chose them and what chark missed are in [Accuracy](../concetti/accuratezza.md#cryptography).

## Try them on your own code

Your project counts more than any table. Run each tool on it, and check by hand ten places that one finds and another does not:

```sh
chark-server try ./my-repo -f cbom-json=chark.json     # no server needed
cbom -o cdxgen.json ./my-repo                          # cdxgen
cbomkit scan code ./my-repo -o cbomkit.json            # CBOMkit 3, beta
```

The command of chark is in [Try it without installing](../guida/prova.md); those of the others are in their documentation.
