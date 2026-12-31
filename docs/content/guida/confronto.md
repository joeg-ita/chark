---
title: "Compare two SBOMs: new vulnerabilities and crypto changes"
description: "Compare two releases: which components changed, which vulnerabilities are new and why, and which weak or quantum-vulnerable cryptography was added."
---

# Comparing scans

`chark diff OLD NEW` compares two scans of the same project: components, their vulnerabilities and the cryptography they use.

```console
$ chark diff $OLD $NEW
CHANGE   COMPONENT                            ECOSYSTEM  FROM       TO
changed  org.apache.logging.log4j:log4j-core  maven      2.14.1     2.17.1

CHANGE    VULNERABILITY   SEVERITY  EXPLOITED  COMPONENT                            VERSION  FIXED IN  CAUSE
resolved  CVE-2021-44228  critical  yes        org.apache.logging.log4j:log4j-core  2.14.1   2.15.0    components

cryptography: no changes
```

## Why a vulnerability is new

| `CAUSE` | Meaning |
|---|---|
| `components` | The release brought it, or solved it: a component was added, removed or changed version. |
| `data` | The components are the same: the data or what is known about it changed between the two scans. |

The difference matters: the first is the work of who prepared the release, the second would also be in the version in production.

## As a gate

```sh
chark diff $OLD $NEW --fail-on high      # new vulnerabilities, high or critical
chark diff $OLD $NEW --fail-on kev       # new, or newly known to be exploited
chark diff $OLD $NEW --fail-on crypto    # new uses of weak or quantum-vulnerable cryptography
```

It exits with `1` if there is something new, with `2` if one of the scans did not check the vulnerabilities, or if the second has more components that [could not be checked](vulnerabilita.md#unchecked). Development dependencies do not count, nor does cryptography [declared to protect nothing](contesto.md).

!!! tip "Same name, same application"
    The application itself is a component, with the name of its file. If the two scans are of `shop-1.4.war` and `shop-1.5.war`, it looks removed and added, together with the cryptography it uses. In the pipeline, scan a file with a constant name.
