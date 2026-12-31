---
title: "Prioritize crypto migration: harvest now, decrypt later"
description: "Declare how long data must stay secret, and which hashes protect nothing: the post-quantum plan puts first what is already late, with a reason and an expiry."
---

# What your cryptography protects

chark sees that the code computes an MD5. It cannot know whether that MD5 names the files of a cache or checks a signature, or for how many years what you encrypt must stay secret. You say it once, with a reason and an expiry, and the plan begins with what is urgent.

```yaml title="context.yml"
statements:
  - asset: MD5
    paths: [internal/cache/**]
    purpose: identifier
    reason: names of the files in the cache
    expires: 2027-12-31
  - asset: RSA
    paths: [billing/**]
    lifetime: 15y
    exposure: internet
    reason: invoices are kept for ten years, and five more in court
    expires: 2027-12-31
```

```console
$ chark context set main context.yml
$ chark report SCAN_ID -f pqc
MIGRATION PLAN

public key: Find what the keys are for: ML-KEM-768 to establish keys, ML-DSA-65 to sign
    app  deprecated after 2030-12-31, ends 2035-12-31  RSA-2048  late: what it protects today must stay secret beyond the deadline; exposed: internet

DECLARED TO PROTECT NOTHING (it is still not what the profiles ask for)

hash: Replace the hash functions with SHA-256
    app  disallowed  MD5

DECLARED BY THE PROJECT
DOCUMENT  ASSET  PATHS              WHAT                      EXPIRES     STATE             REASON
main      MD5    internal/cache/**  identifier                2027-12-31  applied to 1 use  names of the files in the cache
main      RSA    billing/**         secret for 15y, internet  2027-12-31  applied to 1 use  invoices are kept for ten years, and five more in court
```

RSA is late already: the deadline is 2035, but whoever records an invoice today must not read it before 2041.

The statements count each time a result is read, so also for the scans already made: there is no need to scan again. The results that are stored do not change.

## A statement { #statement }

| Key | Meaning |
|---|---|
| `asset` | The name or the family of an algorithm, such as `MD5` or `RSA`; a protocol, a certificate or a key. `*` is any text. A certificate and a key also match by their algorithm. |
| `paths` | The files where it counts, with the patterns of [`--exclude`](scansioni.md). `**` is every file. |
| `target` | Only for this target. Without it, for all those of the project. |
| `purpose` | Why it protects nothing: see below. |
| `lifetime` | How long what it protects must stay secret: `15y`, `18m`. |
| `exposure` | Who can reach it: `internet`, `internal`, `offline`. |
| `reason` | Required. It is in every report. |
| `expires` | Required. The last day on which the statement counts. |

A statement has either a `purpose`, or `lifetime`, `exposure` or both.

| `purpose` | When |
|---|---|
| `checksum` | It finds errors, not attacks. Only for a hash. |
| `identifier` | It names something. Only for a hash. |
| `unused` | That code never runs. |
| `test` | It is only for tests, in a directory that chark does not recognize. |

## What changes { #effects }

- **What protects nothing** goes to the end of the plan. For `chark diff` it is no longer a regression, but the same algorithm in a file outside `paths` is.
- **`lifetime`** moves the date: the deadline of the profile minus the lifetime of the data. If that day has passed the step is `late` and comes first. It counts for key exchange, public key encryption, protocols and keys. Not for signatures, which only have to hold when they are checked.
- **`exposure`** decides between two steps with the same status and date.

The verdict never changes: an MD5 that is `disallowed` stays so. A [policy](policy.md) decides whether to believe the statement:

```rego
names[id] := name if some {"id": id, "name": name} in input.cryptoAssets

deny contains msg if {
	some asset in input.pqc.assets
	asset.status == "disallowed"
	not asset.harmless
	msg := sprintf("%s is not allowed any more", [names[asset.asset]])
}
```

`harmless` is true only if every use of the algorithm in the target is declared so. `input.pqc.context` has the statements. If two of them disagree, the one that says that something is protected counts.

## When a statement does not count { #states }

Every report lists them all, with their state:

| `STATE` | Meaning |
|---|---|
| `applied to 3 uses` | It counts. |
| `matches nothing` | No use has that name in those files: the code has changed, or the name is wrong. |
| `not for this asset: …` | `checksum` or `identifier` for something that is not a hash. |
| `expired` | Check that it is still true, then change `expires`. |

## Who can write them { #trust }

The documents are on the server, not in the repository: changing the code is not enough to declare it harmless. Only a `project-admin` writes them, and the audit log says who and when. A project can have 20 documents of 200 statements each.

!!! warning "A statement is about files, not about lines"
    A new MD5 in a file under `internal/cache/**` is covered by the same statement, whatever it is for. Keep `paths` narrow and `expires` near.

chark does not check that a statement is true: it only shows it, with the name of the document and the reason. The commands are in the [reference](cli.md#policies), the routes in the [API](api.md#routes).
