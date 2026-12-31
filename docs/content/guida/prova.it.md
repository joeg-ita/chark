---
title: "Generare SBOM e CBOM senza installare un server"
description: "Scansiona un jar, un repository o un'immagine container con un comando o con Docker: SBOM, CBOM e piano post-quantum, senza database né account."
---

# Provarlo senza installare

`chark-server try` scansiona una volta e scrive i report. Non gli servono database, account né server, e non lascia nulla tranne i file che chiedi.

```sh
chark-server try shop.war
chark-server try ./my-repo -f html=report.html -f cyclonedx-json=bom.json
chark-server try ./my-repo -f pqc --profile nist-ir8547,cnsa2
chark-server try docker://alpine:3.20
chark-server try https://github.com/pyca/pynacl
```

Il programma è nella [release](../operazioni/installazione.md#releases) per Linux e macOS, oppure si ottiene con `make build`. Con Docker non c'è nulla da installare:

```sh
docker run --rm -v "$PWD:/src:ro" ghcr.io/joeg-ita/chark-server try /src
docker run --rm -v "$PWD:/src:ro" ghcr.io/joeg-ita/chark-server try /src -f html > report.html
```

!!! note "Dalla prossima release"
    `try` non è nella versione 0.3.0. Fino alla prossima, compilalo dai sorgenti.

Per una directory o un file nulla lascia la tua macchina: funziona anche `docker run --network none`. Un repository e un'immagine si scaricano da dove sono.

## Le vulnerabilità

Senza `--vulns` non vengono cercate, e l'ultima riga sul terminale lo dice. Con l'opzione, chark trova i componenti, poi scarica gli avvisi pubblici dei loro ecosistemi, li confronta qui e li dimentica:

```sh
chark-server try ./my-repo --vulns
```

- Le fonti vedono quali ecosistemi usi, mai quali pacchetti.
- Ogni esecuzione scarica di nuovo. A fine 2026 sono 4 MB per Rust, 11 per Maven, 13 per Go, 39 per PyPI, 96 per Debian e 226 per npm, più 3 in ogni caso. npm richiede circa un minuto.
- Il NVD è escluso. Per questo qualche vulnerabilità non ha gravità, e i pacchetti C e C++ di Conan e vcpkg risultano non verificati.

## Che cosa richiede un server

| | `try` | [Server](../avvio-rapido.md) |
|---|:-:|:-:|
| Componenti, crittografia, piano post-quantum, tutti i formati di report | ✅ | ✅ |
| Vulnerabilità | con `--vulns` | ✅ |
| Scansioni che restano, [confronti](confronto.md), [ricerca](ricerca.md), [chi si fida di chi](fiducia.md) | | ✅ |
| [Policy](policy.md), `--fail-on`, [VEX](vex.md), [contesto](contesto.md) | | ✅ |
| [Interfaccia web](web.md), progetti, ruoli, notifiche | | ✅ |

Quindi `try` non è per una pipeline: esce con `0` qualunque cosa trovi, e con `2` se non ha potuto scansionare.

## Opzioni

| Opzione | Significato |
|---|---|
| `-f FORMATO[=FILE]` | Un [formato](report.md), ripetibile. Default: `table`. |
| `-o DIR` | Directory per i file di `-f`. |
| `--profile ID` | [Profili](post-quantum.md) per la crittografia post-quantum. |
| `--vulns` | Cerca anche le vulnerabilità. |
| `--name NOME` | Nome di ciò che si scansiona: con Docker sarebbe `src`. |
| `--exclude GLOB` | Percorsi da non scansionare, ripetibile. |
| `--ref REF`, `--platform OS/ARCH` | Del repository, dell'immagine. |
| `-c FILE` | Una [configurazione](../operazioni/configurazione.md) del server, per i limiti, i plugin e gli host privati. |

Un `chark-server.yml` nella directory corrente viene ignorato, a differenza di `serve`: può appartenere a ciò che stai scansionando, e una configurazione può avviare programmi.
