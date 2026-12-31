---
title: "Data model: components, crypto assets and their links"
description: "The graph of a scan: components, crypto assets, vulnerabilities and the relations contains, uses and provides, with evidence and confidence for each."
---

# Data model

The result of a scan is a graph. The format `chark-json` is the graph itself: the other formats are views of it.

```mermaid
flowchart LR
    APP["shop.war"] -->|contains| L["bcprov-jdk18on 1.77"]
    APP -->|uses| TLS["TLS 1.2"]
    L -->|provides| ALG["RSA · AES · …"]
    CVE["CVE-2025-14813"] -->|affects| L
```

## Components

| Field | Meaning |
|---|---|
| `purl` | The [package URL](https://github.com/package-url/purl-spec), what the vulnerabilities are compared with. |
| `locations` | Where it is, nested archives included: `app.ear!/web.war!/WEB-INF/lib/x.jar`. |
| `identification` | The method and the confidence, from 0 to 1. Maven metadata are worth more than the name of a file. |
| `scope` | `excluded` for what is needed only for development: it does not count in the gates. |
| `hashes`, `licenses` | Those of the file, and those declared. |

## Cryptography

A crypto asset is an algorithm, a protocol, a certificate or a key. Two relationships are kept apart, because they mean different things:

- **uses**: a file shows that the component asks for that algorithm, or has it configured.
- **provides**: the code of the algorithm is in the component, which is what a library is for. Nothing says that it runs.

Where the code calls a library, the evidence of the use says which one: `api` is the name of what is called, and `library` the component that it is part of. So from an algorithm you get to the library to upgrade, and to its vulnerabilities. `library` is missing for the platform, as `javax.crypto`, and where chark is not sure: see the [limits](../guida/crittografia.md#called).

An algorithm that is only provided is counted in the table, not listed.

## Vulnerabilities

The advisories about the same problem become one vulnerability, with the CVE as ID and the others as aliases. For each component it says which advisories affirm it, the versions that fix it and, if there is one, the *assessment*: not affected, and why.

## How much to trust it { #confidence }

| The report says | It means |
|---|---|
| `unchecked` in the vulnerability data | There are no data for that ecosystem: nothing is known. |
| Components without an exact version | `flask>=2` or a relocated library cannot be compared. The report says how many there are. |
| `unknown` severity | No source gives one. It is not low. |
| "chosen at run time" | The name of the algorithm is not in the code: it can be any. |
| "linked" in a Go binary | The function is in the program. It may never be called. |
| Skipped files | A limit was reached, or an archive is damaged: the warnings say which. |
