---
title: "Tutorial: SBOM e blocco delle vulnerabilità in pipeline"
description: "Scansiona ogni build, conserva la SBOM con l'artefatto e ferma la release se compare una vulnerabilità grave. Passo per passo, con una API key."
---

# 1. Scansione nella pipeline

Alla fine di questo tutorial ogni build di `shop` viene scansionata, la sua SBOM resta insieme all'artefatto e una vulnerabilità grave ferma il rilascio.

!!! abstract "Cosa serve"
    Un server raggiungibile dai runner, via https · un account `project-admin` del progetto, o `system-admin`

## 1. Una chiave per la pipeline

Una API key appartiene a un solo progetto e non può mai amministrarlo. Il suo valore è mostrato solo adesso:

```console
$ chark -p shop key create ci --role scanner
key ce36bdc793c0b10b (ci, scanner), valid until 2027-03-27 17:23:50. It is not shown again:
chark_ce36bdc793c0b10b_…
```

Conservala nei segreti della CI. Il client la legge da `CHARK_API_KEY`; nessuna opzione la accetta, perché sarebbe visibile nella lista dei processi.

## 2. Scansionare e conservare i report

```sh
export CHARK_SERVER=https://chark.example.com
export CHARK_API_KEY=...            # dai segreti della CI

chark scan build/shop.war --target shop -o reports \
  -f table -f cyclonedx-json=bom.json -f sarif=chark.sarif -f html=report.html
```

`--target` dice di quale applicazione del progetto si tratta. Senza, il nome viene dal file, quindi `shop-1.4.0.war` e `shop-1.5.0.war` sarebbero due applicazioni.

## 3. Fermare il rilascio

| Codice di uscita | Significato |
|:-:|---|
| `0` | Successo. |
| `1` | La scansione è riuscita, e `--fail-on` o una policy dice di no. |
| `2` | Errore: la scansione non è finita, o qualcosa non si è potuto verificare. |

```console
$ chark scan build/shop.war --target shop --fail-on critical
…
chark: --fail-on critical: 4 vulnerabilities with severity critical or higher
$ echo $?
1
```

I report vengono scritti prima che il gate decida, quindi ci sono anche quando la build fallisce. Un server senza dati per l'ecosistema dell'artefatto, o componenti senza versione esatta, danno `2`: "non verificato" non sembra mai "nessuna vulnerabilità". Scansiona l'artefatto compilato o versiona il lock file; `--allow-unchecked` [lo accetta](../guida/vulnerabilita.md#unchecked).

## 4. Solo ciò che è nuovo

Un'applicazione che ha già vulnerabilità vecchie non passerebbe mai. Confrontala con l'ultima release e ferma solo ciò che porta la modifica:

```sh
chark scan build/shop.war --target shop -f table
NEW=$(chark scans list --target shop --limit 1 --json | jq -r '.[0].id')
chark diff "$LAST_RELEASE" "$NEW" --fail-on high
```

`LAST_RELEASE` è l'ID della scansione della versione in produzione, che la pipeline conserva al momento del rilascio. [Confrontare le scansioni](../guida/confronto.md) spiega l'output.

## Passi successivi

- File già pronti: [GitHub Actions](../integrazioni/github-actions.md) e [GitLab CI](../integrazioni/gitlab-ci.md).
- Poi: [Triage delle vulnerabilità](triage.md).
