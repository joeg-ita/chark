---
title: "Quick start: SBOM and CBOM server in four steps"
description: "Build chark, start the server with PostgreSQL, load the vulnerability data and scan your first jar, repository or container image on one machine."
---

# Quick start

From zero to the first report, on one machine. To see first what it finds, without a server or a database: [Try it without installing](guida/prova.md).

## Requirements

- Go 1.27 or later, to build chark.
- PostgreSQL 16 or later. With Docker or Podman, `make db-up` starts one meant only for tests.

To run everything in containers, see [Installation](operazioni/installazione.md).

## Build

```sh
git clone https://github.com/joeg-ita/chark.git && cd chark
make build      # bin/chark (client) and bin/chark-server
```

## Start the server

1. **Point it to the database.** The URL can hold a password, so it is not accepted in the configuration file:

    ```sh
    export CHARK_DATABASE_URL=postgres://chark:...@localhost/chark
    bin/chark-server config init          # writes a commented chark-server.yml: set data_dir
    ```

2. **Create the first administrator.** There are no default credentials; the command asks for the password:

    ```sh
    bin/chark-server admin create alice
    ```

3. **Load the vulnerability data.** The first time it downloads about 750 MB. Without this step the scans say that the vulnerabilities were not checked:

    ```sh
    bin/chark-server vulndb update
    ```

4. **Start it**, on `http://127.0.0.1:8080`:

    ```sh
    bin/chark-server serve
    ```

## First scan

From another terminal:

```sh
export CHARK_SERVER=http://127.0.0.1:8080
bin/chark login -u alice
bin/chark project create shop
export CHARK_PROJECT=shop

bin/chark scan shop.war                                             # table on stdout
bin/chark scan ./my-repo -f cyclonedx-json=bom.json -f html=report.html
bin/chark scan https://github.com/joeg-ita/chark --ref master       # cloned by the server
bin/chark scan docker://alpine:3.20                                 # downloaded by the server
```

The end of the table sums up what was found, and what was not checked:

```text
cryptography: 3 algorithms (46 more offered by libraries, use not seen), 3 protocols, 1 certificates (0 expired), 0 private keys
post-quantum: 2 of these must be migrated (chark report -f pqc has the plan)
34 vulnerabilities: 4 critical, 12 high, 18 medium
4 components in shop.war · 7078 files, 4 archives, 0 skipped · 0.4s
```

The last line is the ID of the scan. It goes to stderr, so it is not in a report that you save from stdout:

```text
scan 0b7e3c52-6d1f-4c1b-9a57-2f0c8d1e4a90 · target shop-war
```

A scan stays on the server: `chark report SCAN_ID -f FORMAT` writes any other format without scanning again, and `chark scans list` finds the ID later.

## In the browser

Open <http://127.0.0.1:8080/ui/> and log in as `alice`: the scan is in the project `shop`, with its vulnerabilities, cryptography and post-quantum plan. The [web interface](guida/web.md) can also start scans of git repositories and images.

![A scan in the web interface](assets/ui/vulnerabilities.png)

## Next steps

- Put it in the pipeline: [Scan in the pipeline](tutorial/ci.md).
- The ideas behind it: [Overview](concetti/panoramica.md) and [Data model](concetti/modello.md).
- Every command: [CLI](guida/cli.md), [`chark-server`](operazioni/server.md) and [HTTP API](guida/api.md).
- For more than one machine: [Installation](operazioni/installazione.md) and [Security model](operazioni/sicurezza.md).
