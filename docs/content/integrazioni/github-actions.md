---
title: "SBOM and vulnerability scan in GitHub Actions"
description: "Scan every push with GitHub Actions, show the vulnerabilities in the Security tab with SARIF, and stop the merge when a policy denies it."
---

# GitHub Actions

Scan every push, show the vulnerabilities in the *Security* tab, and stop the merge when a rule says no.

!!! abstract "What you need"
    A chark server that the runners can reach over https (those hosted by GitHub need a public address, otherwise use self-hosted runners) · an API key of the project

## 1. The key

```sh
chark -p shop key create github --role scanner        # shown only once
gh secret set CHARK_API_KEY                           # paste it here
gh variable set CHARK_SERVER --body https://chark.example.com
```

## 2. The workflow

Go builds the client in the job. When a [release](../operazioni/installazione.md#releases) is published, use its version in place of `master`.

```yaml title=".github/workflows/chark.yml"
name: chark
on: [push]

permissions:
  contents: read
  security-events: write      # to publish the SARIF report

jobs:
  scan:
    runs-on: ubuntu-latest
    env:
      CHARK_SERVER: ${{ vars.CHARK_SERVER }}
      CHARK_API_KEY: ${{ secrets.CHARK_API_KEY }}
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with: {go-version: "1.27"}
      - run: go install github.com/joeg-ita/chark/cmd/chark@master   # better: a commit
      - run: make package                                           # your build
      - run: |
          chark scan build/shop.war --target shop -o reports \
            -f table -f cyclonedx-json=bom.json -f sarif=chark.sarif --fail-on high
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with: {sarif_file: reports/chark.sarif}
      - if: always()
        uses: actions/upload-artifact@v4
        with: {name: chark, path: reports}
```

`if: always()` publishes the reports also when the gate fails: that is when they are needed.

## 3. Verify

`chark -p shop scans list` shows the scan, made by the key `github`. The code scanning alerts are in *Security → Code scanning*.

!!! warning "Pull requests from forks"
    GitHub does not give the secrets to the workflows of a fork, so this one does not start scans there. Do not work around it with `pull_request_target`: it would run the code of a stranger with your key.
