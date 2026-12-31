---
title: "Simulate dependency upgrades before you make them"
description: "See which vulnerabilities an upgrade solves or introduces, and which post-quantum algorithms it offers, before touching the code. No new scan needed."
---

# Simulating upgrades

`chark simulate` answers "what if": if these components had another version, which vulnerabilities would go away, which would come, and which steps of the [post-quantum plan](post-quantum.md) would become possible? It works on a scan that is already there, and saves nothing.

## Let chark suggest { #suggest }

Without components it looks for the upgrades by itself. This is a repository with a small set of test advisories: with the real data the versions are higher.

```console
$ chark simulate $SCAN
UPGRADES
COMPONENT                            ECOSYSTEM  FROM    TO              RESOLVES  INTRODUCES  ENABLES
org.apache.logging.log4j:log4j-core  maven      2.14.1  2.16.0          2         -           -
cryptography                         pypi       41.0.0  49.0.0 (major)  -         -           2
django                               pypi       3.2.0   3.2.5           1         -           -

VULNERABILITIES
CHANGE    VULNERABILITY   SEVERITY  EXPLOITED  COMPONENT                            VERSION
resolved  CVE-2021-35042  critical  -          django                               3.2.0
resolved  CVE-2021-44228  critical  yes        org.apache.logging.log4j:log4j-core  2.14.1
resolved  CVE-2021-45046  critical  -          org.apache.logging.log4j:log4j-core  2.14.1

POST-QUANTUM PLAN
STATE    KIND        ASSETS                 USED BY               WITH
enabled  public key  RSA-2048               (the target), in web  cryptography 49.0.0
enabled  signature   RSA-PKCS1-1.5-SHA-256  (the target), in web  cryptography 49.0.0

vulnerabilities before: 3 critical, 0 high, 0 medium, 0 low, 0 unknown; 1 exploited
vulnerabilities after:  0 critical, 0 high, 0 medium, 0 low, 0 unknown; 0 exploited
note: what the new versions depend on, and whether the code works with them, is not simulated
```

For each component it takes the **lowest version known to solve everything**, and looks at that version too. Log4j 2.15.0 solves CVE-2021-44228 but has CVE-2021-45046, so the suggestion is a later one. A preview, such as `2.0.0-rc1`, is suggested only if there is nothing else.

```sh
chark simulate $SCAN --suggest vulnerabilities --severity high   # what is needed to pass --fail-on high
chark simulate $SCAN --suggest pqc                               # only for the migration plan
```

Development dependencies are left out, and so is what an [assessment](vex.md) says is not affected.

## Try your versions { #versions }

```sh
chark simulate $SCAN cryptography@49.0.0 org.apache.logging.log4j:log4j-core@2.17.1
chark simulate $SCAN lodash@4.17.20=4.17.21              # only where it is 4.17.20
chark simulate $SCAN django@4.2.7 --suggest vulnerabilities   # yours, and the others suggested
```

A version replaces all the earlier ones in the target. If a name is in more than one ecosystem, add `--ecosystem`. chark does not check that the version was published.

## Reading the result

| Column | Meaning |
|---|---|
| `(major)` | The first number changes, or the second after a `0`: the code may have to change. |
| `RESOLVES`, `INTRODUCES` | Vulnerabilities that go away, and those that the new version brings. |
| `ENABLES` | Steps of the plan for which a library then has the algorithms. |

| `STATE` of a step | Meaning |
|---|---|
| `ready` | A library has already what is needed. |
| `enabled` | It has with these upgrades. |
| `upgradable` | Another upgrade, in the last column, would give it. |
| `blocked` | No library of the target has a version known to have it. The platform may: see `chark pqc`. |

In every state the code is still to change: an upgrade makes the new algorithms available, it does not use them. Steps about protocols are not there, because they depend on the configuration.

`NOT SOLVED` has what no upgrade solves, and why.

## What it does not know { #limits }

- **What the new versions depend on.** They can bring other components, or ask for other versions. Scan again after the upgrade.
- **Whether the code works** with them.
- **Packages of the operating system**: they are counted, not simulated. Update the system or the base image.
- **Copies inside another library** (shaded or relocated): they change with the library that has them.
- **Go binaries**: if the vulnerable functions were not there, it is assumed for the new version too.
- What had no vulnerability data is still not checked, and the notes say so.

Before and after are both compared with the data of today, so the difference comes only from the versions. For a scan made with `--as-of` it is the data of that day.

The page **Upgrades** of a scan in the [web interface](web.md) does the same, and so does `POST …/scans/{scan}/simulate` in the [API](api.md#routes).
