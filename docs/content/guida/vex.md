---
title: "OpenVEX and reachability of vulnerabilities in Go binaries"
description: "Discard vulnerabilities that do not affect you: chark looks for the vulnerable functions in Go binaries and applies the OpenVEX documents of your team."
---

# Reachability and VEX

A vulnerable library in the artifact does not always mean a vulnerable application. chark takes the reasons from two places: the binary, and the people who know the code.

## Go binaries { #go }

The Go database names the vulnerable functions. chark looks for them in the binary, also in a stripped one:

| In the binary | Assessment |
|---|---|
| None of them | `not_affected`, with the justification `vulnerable_code_not_present`: the linker left them out. |
| Some of them | The program *could* call them. chark does not follow the calls. |
| The advisory names no function | None: the match stays on the module. |

Source code and the other languages are not covered.

## VEX documents

What people know goes in [OpenVEX](https://openvex.dev/) 0.2.0 documents, kept in the project:

```sh
chark report SCAN_ID -f openvex-json > triage.json     # a draft to edit
chark vex set triage triage.json                       # add or replace
chark vex list
chark vex remove triage
```

They apply to the scans that start later: those already done do not change. A project can have 100 documents, and only a `project-admin` changes them, because they hide vulnerabilities from the gates.

| `status` | Effect |
|---|---|
| `not_affected` | It does not count in the gates. It needs a `justification` or an `impact_statement`. |
| `fixed` | It does not count in the gates. |
| `affected`, `under_investigation` | It counts. The reports show it. |

`products` can name the artifact or the component by purl. A purl without a version is valid for all of them: prefer the exact one, so that an upgrade asks the question again.

## Who wins

The evidence in the binary beats a statement: if a document says `vulnerable_code_not_present` and the function is there, the vulnerability counts and the report says that the two disagree.

What is not affected stays in every report, with its reason. It only stops counting for `--fail-on`, `diff` and the policies that look at the assessment.
