---
title: "Avvio rapido: server SBOM e CBOM in quattro passi"
description: "Compila chark, avvia il server con PostgreSQL, carica i dati sulle vulnerabilità e scansiona il primo jar, repository o immagine container su una macchina."
---

# Avvio rapido

Da zero al primo report, su una sola macchina. Per vedere prima che cosa trova, senza server né database: [Provarlo senza installare](guida/prova.md).

## Requisiti

- Go 1.27 o successivo, per compilare chark.
- PostgreSQL 16 o successivo. Con Docker o Podman, `make db-up` ne avvia uno pensato solo per i test.

Per eseguire tutto in container, vedi [Installazione](operazioni/installazione.md).

## Compilare

```sh
git clone https://github.com/joeg-ita/chark.git && cd chark
make build      # bin/chark (client) e bin/chark-server
```

## Avviare il server

1. **Indica il database.** L'URL può contenere una password, quindi non è ammesso nel file di configurazione:

    ```sh
    export CHARK_DATABASE_URL=postgres://chark:...@localhost/chark
    bin/chark-server config init          # scrive un chark-server.yml commentato: imposta data_dir
    ```

2. **Crea il primo amministratore.** Non ci sono credenziali predefinite; il comando chiede la password:

    ```sh
    bin/chark-server admin create alice
    ```

3. **Carica i dati sulle vulnerabilità.** La prima volta scarica circa 750 MB. Senza questo passo le scansioni dicono che le vulnerabilità non sono state verificate:

    ```sh
    bin/chark-server vulndb update
    ```

4. **Avvialo**, su `http://127.0.0.1:8080`:

    ```sh
    bin/chark-server serve
    ```

## Prima scansione

Da un altro terminale:

```sh
export CHARK_SERVER=http://127.0.0.1:8080
bin/chark login -u alice
bin/chark project create shop
export CHARK_PROJECT=shop

bin/chark scan shop.war                                             # tabella su stdout
bin/chark scan ./my-repo -f cyclonedx-json=bom.json -f html=report.html
bin/chark scan https://github.com/joeg-ita/chark --ref master       # clonato dal server
bin/chark scan docker://alpine:3.20                                 # scaricata dal server
```

La fine della tabella riassume cosa è stato trovato, e cosa non è stato verificato:

```text
cryptography: 3 algorithms (46 more offered by libraries, use not seen), 3 protocols, 1 certificates (0 expired), 0 private keys
post-quantum: 2 of these must be migrated (chark report -f pqc has the plan)
34 vulnerabilities: 4 critical, 12 high, 18 medium
4 components in shop.war · 7078 files, 4 archives, 0 skipped · 0.4s
```

L'ultima riga è l'ID della scansione. Va su stderr, quindi non finisce in un report salvato da stdout:

```text
scan 0b7e3c52-6d1f-4c1b-9a57-2f0c8d1e4a90 · target shop-war
```

La scansione resta sul server: `chark report SCAN_ID -f FORMATO` scrive ogni altro formato senza scansionare di nuovo, e `chark scans list` ritrova l'ID in seguito.

## Nel browser

Apri <http://127.0.0.1:8080/ui/> e accedi come `alice`: la scansione è nel progetto `shop`, con vulnerabilità, crittografia e piano post-quantum. Dall'[interfaccia web](guida/web.md) si possono anche avviare scansioni di repository git e immagini.

![Una scansione nell'interfaccia web](assets/ui/vulnerabilities.png)

## Passi successivi

- Metterlo nella pipeline: [Scansione nella pipeline](tutorial/ci.md).
- Le idee alla base: [Panoramica](concetti/panoramica.md) e [Modello dei dati](concetti/modello.md).
- Tutti i comandi: [CLI](guida/cli.md), [`chark-server`](operazioni/server.md) e [API HTTP](guida/api.md).
- Per più di una macchina: [Installazione](operazioni/installazione.md) e [Modello di sicurezza](operazioni/sicurezza.md).
