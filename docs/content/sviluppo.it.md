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
| `make lint`, `make fmt` | `go vet` e gofmt. |
| `make image`, `make image-test` | Costruisce l'immagine container; la avvia e fa una scansione. |
| `make docs`, `make docs-serve` | Genera questo sito; lo serve mentre scrivi. |
| `make proto` | Genera il codice gRPC dei plugin esterni. |

L'[architettura](concetti/architettura.md) dice dove sono le cose. `CLAUDE.md`, nel repository, contiene gli invarianti da rispettare.

## Regole del progetto

- Ogni funzionalità ha i suoi test, e un'attività è finita quando `make check` è verde.
- Un test non usa Internet: server git, database delle vulnerabilità e identity provider sono riprodotti in memoria.
- Una nuova rotta deve stare nella tabella dei permessi in `internal/server/matrix_test.go`, per ogni ruolo.
- I report SBOM e SARIF sono verificati con gli schemi ufficiali.
- Codice e commenti sono in inglese.

Per controllare un report prodotto da chark:

```sh
CHARK_VALIDATE_CDX=$PWD/bom.json go test ./plugins/report/cyclonedx -run TestValidateFile
CHARK_VALIDATE_SPDX=$PWD/bom.spdx.json go test ./plugins/report/spdx -run TestValidateFile
CHARK_VALIDATE_SARIF=$PWD/chark.sarif go test ./plugins/report/sarif -run TestValidateFile
```

## Questa documentazione

Le pagine sono in `docs/content`: `pagina.md` è in inglese, `pagina.it.md` in italiano. Un push su `master` le pubblica. I test falliscono se un comando, una rotta dell'API o una chiave della configurazione manca dalle pagine di riferimento, in una delle due lingue. I dettagli sono in `docs/README.md`.

## Licenza

Apache License 2.0.
