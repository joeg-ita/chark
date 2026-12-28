# Security policy

## Reporting a vulnerability

Use a [private report](https://github.com/joeg-ita/chark/security/advisories/new) on GitHub. Do not open a public issue with the details.

Say which version you used, how to reproduce the problem, and what someone could do with it. A file that shows it helps: say so if it is dangerous to open.

What to expect:

1. An answer within 10 working days, saying whether the problem is confirmed.
2. A fix, or a way to avoid the problem, before the details are public. The aim is within 30 days for what is critical or high, and 90 for the rest.
3. A security advisory with a CVE, that thanks you unless you prefer otherwise.

chark is maintained by a small project: these are aims, not a contract.

## Supported versions

Only the last published version gets security fixes. Before 1.0.0 there are no parallel branches.

## What is a vulnerability

chark opens files that nobody has checked. These are vulnerabilities, among others:

- an artifact or a repository that makes the server run code, read other files, reach a private address, or stop;
- a caller that reads or changes a project without the role for it;
- a secret in a log, in an error or in a report.

These are not: what the [security model](https://joeg-ita.github.io/chark/operazioni/sicurezza/) says is not covered, and a library with a known vulnerability in code that chark does not call. A component or a vulnerability that a scan does not find is a bug: open an [issue](https://github.com/joeg-ita/chark/issues).

## Checking a release

[How to verify](https://joeg-ita.github.io/chark/operazioni/installazione/#releases) that an archive or an image was built by this repository.
