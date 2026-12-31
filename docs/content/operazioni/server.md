---
title: "chark-server command reference"
description: "The commands and environment variables of chark-server: serve, try, admin, configuration, migrations and the vulnerability database."
---

# `chark-server`

```sh
chark-server [-c FILE] COMMAND
```

| Command | What it does |
|---|---|
| `serve` | Starts the API and the workers. |
| [`try PATH`](../guida/prova.md) | Scans once and writes the reports, without a database or a server. |
| `admin create USER` | Creates a `system-admin`. Asks for the password, or reads it from stdin. |
| `admin reset-password USER` | Gives a new password to any user, also to one who logs in with OIDC or LDAP. |
| `config init [FILE]` | Writes the commented configuration. |
| `config validate` | Checks the configuration, options of the plugins included. |
| `migrate` | Updates the schema of the database. `serve` does it too. |
| `vulndb update` | Downloads what changed in the public databases. |
| `vulndb status` | Shows the data loaded. |
| `vulndb keygen FILE` | Makes the keys for the snapshots: `FILE` (secret) and `FILE.pub`. |
| `vulndb export --key FILE SNAPSHOT` | Writes the signed snapshot, with `SNAPSHOT.sig`. |
| `vulndb import --key FILE.pub SNAPSHOT` | Checks and loads it. `--force` accepts older data too. |
| `vulndb verify --key FILE.pub SNAPSHOT` | Only checks it. |
| `version` | Prints the version. |

## Environment

| Variable | Meaning |
|---|---|
| `CHARK_SERVER_CONFIG` | Configuration file, as `-c`. Default: `./chark-server.yml`. |
| `CHARK_DATABASE_URL` | URL of PostgreSQL, instead of `database.url_file`. |
| `CHARK_LDAP_BIND_PASSWORD` | Password of `auth.ldap.bind_dn`, instead of the file. |
| `CHARK_OIDC_CLIENT_SECRET` | Secret of the OIDC client, instead of the file. |

The keys of the file are in [Configuration](configurazione.md).
