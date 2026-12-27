# Policies in Rego

A policy says when a scan is acceptable. It is written in [Rego](https://www.openpolicyagent.org/docs/policy-language), belongs to the project, and is evaluated by the server.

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

A project can have 20 policies, of 256 KiB at most. All of them are evaluated.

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

## An error is never an approval

| What happens | Exit code |
|---|:-:|
| No policy denies | `0` |
| A policy denies | `1` |
| The project has no policies, one has an error or takes more than 10 seconds | `2` |

A violation wins over an error of another policy. The policies have no access to the network or to the environment of the server.
