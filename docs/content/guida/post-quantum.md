---
title: "PQC migration plan with NIST, CNSA 2.0 and EU deadlines"
description: "Find the RSA, DH and elliptic curves that a quantum computer breaks, and get a migration plan with the NIST IR 8547, CNSA 2.0, BSI and EU deadlines."
---

# Post-quantum readiness

`chark pqc` turns the inventory of the cryptography into a plan: what a quantum computer breaks, until when it is allowed, what replaces it, and which upgrade offers the replacement.

```sh
chark pqc shop.war --profile nist-ir8547,cnsa2
chark report SCAN_ID -f pqc --profile bsi-tr-02102      # other rules, same scan
```

The plan is also in the `html` format. In CycloneDX the verdicts are properties of the assets.

## Profiles

| Profile | Dates for quantum-vulnerable algorithms |
|---|---|
| `nist-ir8547` (default) | Deprecated after 2030, disallowed after 2035, whatever the size of the key. |
| `eu-pqc-roadmap` (default) | Medium risk: 2035. Key establishment is deprecated after 2030, the date for data confidential for ten years or more. |
| `eu-pqc-high-risk` | 2030. |
| `bsi-tr-02102` | 2031 to establish keys, 2035 for signatures, 2029 for DSA. |
| `cnsa2` | New acquisitions from 2027, everything by 2031. Only the largest parameters. |

!!! warning "A reading, not legal advice"
    The profiles are chark's reading of the documents, each with its source and the day it was checked. `cnsa2` was checked on extracts and secondary sources, because the document of the NSA could not be downloaded. There is no ANSSI profile for the same reason.

All the dates side by side, with those of Chrome and of the US agencies: [Post-quantum deadlines](../howto/pqc-deadlines.md).

## Verdicts { #verdicts }

| `QUANTUM` | Meaning |
|---|---|
| `vulnerable` | A quantum computer breaks it: RSA, DH, elliptic curves. |
| `weak` | It is not to be used today either: MD5, SHA-1, DES. |
| `hybrid` | A classical and a post-quantum algorithm together. |
| `resistant` | Post-quantum, or symmetric with enough bits. |
| `unknown` | It is chosen at run time or negotiated. It does not mean safe. |

## What only you know

A profile gives the same verdict to an MD5 that names files in a cache and to one that checks a signature. Say [what the cryptography protects](contesto.md), and for how long, and the plan puts first what is urgent.

## A profile of your own

The rules are data. A server can add its own, or replace one, and choose the default ones:

```yaml title="chark-server.yml"
plugins:
  pqc:
    profiles: [nist-ir8547, acme]
    profile_files: [/etc/chark/acme.yaml]
```

```yaml title="/etc/chark/acme.yaml"
id: acme
title: ACME cryptographic policy
source: https://intranet.example.com/crypto
edition: "1"
checked: 2026-12-27
replace: {key-establishment: ML-KEM-768, signature: ML-DSA-65, cipher: AES-256, hash: SHA-256}
rules:
  - match: {families: [DSA]}
    status: disallowed
  - match: {vulnerable: true}
    phases: [{after: 2029-12-31, status: disallowed}]
```

The [built-in profiles](https://github.com/joeg-ita/chark/tree/master/internal/pqc/profiles) show every kind of rule.

## Reading it well

- Under each step there is how to do it: first the libraries that [your code calls](crittografia.md#called), then the others of the target in the same languages, and the platform. `no version known to chark has a post-quantum replacement` means that upgrading that library is not enough: the code has to use another one, or wait.
- In a repository with more modules the steps are of each module: `shop, in services/web` is the code under the nearest directory with a manifest, such as `package.json`, `pom.xml` or `go.mod`, or a lock file. Only the libraries that the module can use are named.
- The statuses are those of the day of the report, not of the scan: a scan of December says in January what is allowed in January. So a [policy](policy.md) can stop a release whose code did not change. The report names the day. A scan made with `--as-of` keeps its own.
- An RSA or EC key can sign or establish keys: if the code does not say which, the nearest date counts.
- What is only linked in a Go binary is apart, because nothing shows that it runs.
- With TLS 1.3 and SSH the key exchange is negotiated: without a configuration that names the groups, the plan says that it is not known.
