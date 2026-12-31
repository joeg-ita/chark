---
title: "Release policies in Rego for SBOM and vulnerabilities"
description: "Write Rego rules that accept or refuse a release by its components, vulnerabilities, licenses and cryptography, with exceptions that expire."
---

# Policies in Rego

A policy says when a scan is acceptable. It is written in [Rego](https://www.openpolicyagent.org/docs/policy-language), belongs to a project or to the whole server, and is evaluated by the server.

```rego title="exploited.rego"
package chark

deny contains msg if {
	some v in input.vulnerabilities
	v.exploited
	msg := sprintf("%s is known to be exploited", [v.id])
}
```

```sh
chark policy check SCAN_ID --file exploited.rego     # try it, without saving
chark policy set exploited exploited.rego
chark scan shop.war --policy                         # also: report SCAN_ID --policy
```

## Rules

The package is `chark`. Two rules matter, and both are sets of messages:

| Rule | Effect |
|---|---|
| `deny` | Each message is a violation: exit code `1`. |
| `warn` | Shown, without changing the exit code. |

An element can also be an object with `msg` and other fields of your choice.

A project can have 20 policies, of 256 KiB at most, and the server as many. All of them are evaluated.

## Input

`input` is the scan in the format `chark-json`. The best way to know it is to look at one:

```sh
chark report SCAN_ID -f chark-json | jq '.vulnerabilities[0]'
```

| Path | Content |
|---|---|
| `input.components[]` | `id`, `name`, `version`, `purl`, `scope`, `locations`, `licenses`. |
| `input.vulnerabilities[]` | `id`, `severity`, `exploited`, `epss.score`, `cwes`, `affects[]` with `component`, `fixed` and `assessment`. |
| `input.cryptoAssets[]` | `name`, `assetType`, `algorithm`, `certificate.notAfter`, `evidence`. |
| `input.pqc.assets[]` | `asset`, `quantum`, `status`, `linked`, `verdicts`. |
| `input.relationships[]` | `from`, `to`, `type`. |
| `input.metadata.vulnDB` | Date of the data and `unchecked`; missing if the vulnerabilities were not looked for. |

[`release.rego`](https://github.com/joeg-ita/chark/blob/master/examples/policies/release.rego) is a complete example: severity, exploited vulnerabilities, expired certificates, missing data.

!!! warning "What is missing is undefined"
    In Rego a condition on a field that is not there is undefined, not false, and the rule stays silent. `not a.assessment.status in {"fixed"}` says nothing about what has no assessment: write a rule of its own and negate that.

    ```rego
    dismissed(a) if a.assessment.status in {"not_affected", "fixed"}
    ```

## Policies of the server

A `security-admin` writes the rules that every project must respect. They are evaluated together with those of the project, which can add others but not remove these.

```sh
chark policy check SCAN_ID --file company.rego       # try it on some scans first
chark policy set --global company company.rego       # it counts at once, for every project
chark policy list                                    # those of the project and of the server
```

!!! warning "It counts from the next check"
    A new policy of the server can stop the pipelines of everybody. Begin with `warn`, and change it to `deny` when the projects are ready.

The projects still decide what is scanned (`--exclude`, `--disable-plugin`) and write the [VEX documents](vex.md) and those about [their cryptography](contesto.md), which change what a policy sees. All of it is in the audit log. A policy that does not look at `harmless` ignores the second ones.

## Exceptions

A violation that cannot be fixed now can be accepted until a day, saying why.

```sh
chark policy check SCAN_ID
# deny  company (server): CVE-2026-1234 is known to be exploited
chark exception add company "CVE-2026-1234 is known to be exploited" \
  --global --target web --days 30 --reason "Not reachable, fixed in the release of March"
```

- It counts for that message, whole, of that policy. If the message changes, for example because it quotes a new version, the violation counts again.
- It lasts one year at most. Then the violation counts again by itself.
- The violation is still shown, as `accepted`, with who accepted it, why and until when.
- For the policies of the project a `project-admin` is enough. For those of the server (`--global`) it takes a `security-admin`: whoever must respect a rule cannot excuse themselves.
- Removing a policy removes its exceptions. `chark exception list` shows the expired ones too.

A stable message makes useful exceptions: name the vulnerability and the component, not a count or a date.

## An error is never an approval

| What happens | Exit code |
|---|:-:|
| No policy denies | `0` |
| A policy denies | `1` |
| There are no policies, one has an error or takes more than 10 seconds | `2` |

If one policy has an error there is no answer, not even from the others. The policies have no access to the network or to the environment of the server.
