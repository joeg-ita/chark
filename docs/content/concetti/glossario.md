---
title: "Glossary: SBOM, CBOM, VEX, PURL, KEV, EPSS and more"
description: "Short definitions of the terms of software supply chain security and post-quantum cryptography used in this documentation: SBOM, CBOM, VEX, KEV, EPSS."
---

# Glossary

**API key**
:   Credential of an automation, bound to one project with the role `scanner` or `viewer`. See [Projects, roles and keys](../guida/progetti.md).

**CBOM**
:   *Cryptography Bill of Materials*: the inventory of algorithms, protocols, certificates and keys. chark writes it in CycloneDX.

**Crypto-agility**
:   How easily an application can change algorithm. In the [plan](../guida/post-quantum.md) it is the upgrade that makes the replacement available.

**EPSS**
:   *Exploit Prediction Scoring System*: the probability that a vulnerability is attacked in the next 30 days.

**EUVD**
:   *European Vulnerability Database*, run by ENISA. chark shows its identifiers as aliases.

**Gate**
:   What turns a scan into an exit code: `--fail-on` or a policy.

**KEV**
:   *Known Exploited Vulnerabilities*: the CISA catalog of those used in real attacks.

**OSV**
:   The format and the database of vulnerabilities by package, which collects those of GitHub, Go and PyPA among others.

**PQC**
:   *Post-Quantum Cryptography*: algorithms that resist quantum computers, such as ML-KEM and ML-DSA.

**Profile**
:   The rules of an authority on which algorithms are allowed, and until when.

**purl**
:   *Package URL*, the identifier of a component: `pkg:maven/org.bouncycastle/bcprov-jdk18on@1.79`.

**Reachability**
:   Whether the vulnerable code can run. chark says whether it is *present* in a Go binary.

**Relocated library**
:   A library copied inside another under a different package (`io.grpc.netty.shaded.io.netty`).

**SBOM**
:   *Software Bill of Materials*: the inventory of the components.

**Snapshot**
:   The vulnerability data in a signed file, for a server without the Internet.

**Target**
:   An application of a project: a repository or an artifact, with its scans.

**VEX**
:   *Vulnerability Exploitability eXchange*: a statement on whether a vulnerability affects a product. chark reads and writes OpenVEX.
