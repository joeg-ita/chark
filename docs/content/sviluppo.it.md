---
title: "Sviluppo: compilare, provare e contribuire a chark"
description: "Compila chark dai sorgenti, esegui i test con PostgreSQL in un container e scopri le regole per modificare lo scanner o la documentazione."
---

# Sviluppo

## Requisiti

Go 1.27 o successivo, e Docker o Podman per il PostgreSQL dei test. Niente cgo.

```sh
make build      # bin/chark e bin/chark-server
make db-up      # PostgreSQL per i test, con i dati in memoria, sulla porta 55432
make check      # tutto ciò che una modifica deve superare
```

| Target | Cosa fa |
|---|---|
| `make test`, `make race` | I test, e i test con il race detector. |
| `make cover` | Fallisce se un package ha meno dell'80% di copertura. |
| `make crypto-coverage` | Quanti nomi delle librerie crittografiche riconosce chark. Con `LIB=openssl` elenca anche quelli che mancano. |
| `make crypto-apis` | Riscrive gli elenchi di quei nomi dai pacchetti pubblicati. Usa la rete. |
| `make lint`, `make fmt` | `go vet` e gofmt. |
| `make image`, `make image-test` | Costruisce l'immagine container; la avvia e fa una scansione. |
| `make helm-test` | Controlla il chart Helm con gli schemi di Kubernetes, e la sua configurazione con `chark-server`. |
| `make docs`, `make docs-serve` | Genera questo sito; lo serve mentre scrivi. |
| `make screenshots` | Rifà le immagini dell'interfaccia web in questo sito, con Chrome. |
| `make vuln` | Vulnerabilità note nel codice che chark chiama. Usa la rete. |
| `make lint-ci` | Controlla script e workflow. Richiede shellcheck. |
| `make release-test` | Prepara una release in `dist/` senza pubblicarla, e la controlla. |
| `make proto` | Genera il codice gRPC dei plugin esterni. |

L'[architettura](concetti/architettura.md) dice dove sono le cose. `CLAUDE.md`, nel repository, contiene gli invarianti da rispettare.

## Regole del progetto

- Ogni funzionalità ha i suoi test, e un'attività è finita quando `make check` è verde.
- Un test non usa Internet: server git, database delle vulnerabilità e identity provider sono riprodotti in memoria.
- Una nuova rotta deve stare nella tabella dei permessi in `internal/server/matrix_test.go`, per ogni ruolo.
- L'interfaccia web si prova in Chrome (`go test ./internal/cli -run TestWeb`). Senza Chrome il test viene saltato, ma non in CI.
- I report SBOM e SARIF sono verificati con gli schemi ufficiali.
- Codice e commenti sono in inglese.

Per controllare un report prodotto da chark:

```sh
CHARK_VALIDATE_CDX=$PWD/bom.json go test ./plugins/report/cyclonedx -run TestValidateFile
CHARK_VALIDATE_SPDX=$PWD/bom.spdx.json go test ./plugins/report/spdx -run TestValidateFile
CHARK_VALIDATE_SARIF=$PWD/chark.sarif go test ./plugins/report/sarif -run TestValidateFile
```

## CI e release { #release }

`.github/workflows/ci.yml` esegue tutto questo a ogni push, una macchina per ogni target, e ogni lunedì, perché le vulnerabilità escono anche quando il codice non cambia.

Per pubblicare una versione:

1. In `CHANGELOG.md` rinomina "Unreleased" in `## 0.1.0 (2027-01-15)`, e uniscilo a `master`. Scrivi la stessa versione in `appVersion` di `deploy/helm/chark/Chart.yaml`.
2. `git tag -a v0.1.0 -m v0.1.0 && git push origin v0.1.0`.
3. Il workflow ripete la CI, pubblica l'immagine, e prepara una **bozza** con archivi, SBOM e firme.
4. Controlla la bozza e pubblicala. Prima di questo passo solo l'immagine è pubblica.

`v0.1.0-rc.1` crea una pre-release, che non diventa `latest`. Un tag pubblicato non si sposta mai: un errore si corregge con una versione nuova.

## Questa documentazione

Le pagine sono in `docs/content`: `pagina.md` è in inglese, `pagina.it.md` in italiano. Un push su `master` le pubblica. I test falliscono se un comando, una rotta dell'API o una chiave della configurazione manca dalle pagine di riferimento, in una delle due lingue. I dettagli sono in `docs/README.md`.

## Licenza

Apache License 2.0.
