---
title: "SBOM e scansione delle vulnerabilità in GitLab CI"
description: "Aggiungi chark a una pipeline GitLab: scansiona l'artefatto, conserva la SBOM CycloneDX e ferma la release se una vulnerabilità o una policy lo chiede."
---

# GitLab CI

!!! abstract "Cosa serve"
    Un server chark raggiungibile dai runner via https · una API key del progetto, nella variabile mascherata e protetta `CHARK_API_KEY` (*Settings → CI/CD → Variables*)

```yaml title=".gitlab-ci.yml"
chark:
  stage: test
  image: golang:1.27
  needs: [package]              # il job che costruisce l'artefatto
  variables:
    CHARK_SERVER: https://chark.example.com
  script:
    - go install github.com/joeg-ita/chark/cmd/chark@master     # meglio: un commit
    - chark scan build/shop.war --target shop -o reports
        -f table -f cyclonedx-json=bom.json -f html=report.html --policy
  artifacts:
    when: always                # anche quando il gate fallisce
    paths: [reports]
    reports:
      cyclonedx: reports/bom.json
```

`artifacts:reports:cyclonedx` passa la SBOM alla lista delle dipendenze di GitLab, nelle edizioni che la prevedono. Se la tua versione non accetta CycloneDX 1.7, imposta [`spec_version`](../guida/report.md) nel server.

Per scansionare il repository senza una build, registralo una volta e lascia che lo cloni il server:

```sh
chark target create api --repo https://gitlab.com/acme/api
chark git-credential set gitlab.com -u oauth2             # se è privato: chiede il token
```

```yaml
  script:
    - chark scan --target api --ref "$CI_COMMIT_SHA" --policy
```

Un GitLab nella tua rete ha un indirizzo privato: l'amministratore di chark deve elencarlo in `git.private_hosts`.
