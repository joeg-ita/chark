---
title: "Riferimento dei comandi di chark-server"
description: "I comandi e le variabili d'ambiente di chark-server: serve, try, admin, configurazione, migrazioni e database delle vulnerabilità."
---

# `chark-server`

```sh
chark-server [-c FILE] COMANDO
```

| Comando | Cosa fa |
|---|---|
| `serve` | Avvia API e worker. |
| [`try PERCORSO`](../guida/prova.md) | Scansiona una volta e scrive i report, senza database né server. |
| `admin create UTENTE` | Crea un `system-admin`. Chiede la password, o la legge da stdin. |
| `admin reset-password UTENTE` | Dà una password nuova a un utente qualsiasi, anche a chi entra con OIDC o LDAP. |
| `config init [FILE]` | Scrive la configurazione commentata. |
| `config validate` | Controlla la configurazione, comprese le opzioni dei plugin. |
| `migrate` | Aggiorna lo schema del database. Lo fa anche `serve`. |
| `vulndb update` | Scarica ciò che è cambiato nei database pubblici. |
| `vulndb status` | Mostra i dati caricati. |
| `vulndb keygen FILE` | Crea le chiavi per gli snapshot: `FILE` (segreta) e `FILE.pub`. |
| `vulndb export --key FILE SNAPSHOT` | Scrive lo snapshot firmato, con `SNAPSHOT.sig`. |
| `vulndb import --key FILE.pub SNAPSHOT` | Lo controlla e lo carica. `--force` accetta anche dati più vecchi. |
| `vulndb verify --key FILE.pub SNAPSHOT` | Lo controlla soltanto. |
| `version` | Scrive la versione. |

## Ambiente

| Variabile | Significato |
|---|---|
| `CHARK_SERVER_CONFIG` | File di configurazione, come `-c`. Default: `./chark-server.yml`. |
| `CHARK_DATABASE_URL` | URL di PostgreSQL, al posto di `database.url_file`. |
| `CHARK_LDAP_BIND_PASSWORD` | Password di `auth.ldap.bind_dn`, al posto del file. |
| `CHARK_OIDC_CLIENT_SECRET` | Segreto del client OIDC, al posto del file. |

Le chiavi del file sono in [Configurazione](configurazione.md).
