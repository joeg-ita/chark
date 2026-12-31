---
title: "SBOM e scansione delle vulnerabilità in GitHub Actions"
description: "Scansiona ogni push con GitHub Actions, mostra le vulnerabilità nella scheda Security con SARIF e ferma il merge se una policy lo nega."
---

# GitHub Actions

Scansiona ogni push, mostra le vulnerabilità nella scheda *Security* e ferma il merge quando una regola dice di no.

!!! abstract "Cosa serve"
    Un server chark raggiungibile dai runner via https (quelli ospitati da GitHub richiedono un indirizzo pubblico, altrimenti usa runner self-hosted) · una API key del progetto

## 1. La chiave

```sh
chark -p shop key create github --role scanner        # mostrata una sola volta
gh secret set CHARK_API_KEY                           # incollala qui
gh variable set CHARK_SERVER --body https://chark.example.com
```

## 2. Il workflow

Il client lo compila Go nel job. Quando è pubblicata una [release](../operazioni/installazione.md#releases), usa la sua versione al posto di `master`.

```yaml title=".github/workflows/chark.yml"
name: chark
on: [push]

permissions:
  contents: read
  security-events: write      # per pubblicare il report SARIF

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
      - run: go install github.com/joeg-ita/chark/cmd/chark@master   # meglio: un commit
      - run: make package                                           # la tua build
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

`if: always()` pubblica i report anche quando il gate fallisce: è allora che servono.

## 3. Verificare

`chark -p shop scans list` mostra la scansione, fatta dalla chiave `github`. Gli avvisi sono in *Security → Code scanning*.

!!! warning "Pull request dai fork"
    GitHub non dà i segreti ai workflow di un fork, quindi questo non avvia scansioni lì. Non aggirarlo con `pull_request_target`: eseguirebbe il codice di uno sconosciuto con la tua chiave.
