---
title: "Progetti, ruoli e chiavi API di un server SBOM"
description: "Dai a ogni team un progetto, scegli chi può leggerlo, scansionare o amministrarlo, crea le API key per le pipeline e consulta l'audit."
---

# Progetti, ruoli e chiavi

Un progetto contiene le applicazioni di un team, con chi può vederle e le regole che seguono.

```sh
chark project create shop --admin bob
chark -p shop member set carol scanner
chark -p shop key create ci --role scanner
```

Il progetto si indica con `-p`, `CHARK_PROJECT` o `chark.yml`. Con una API key, o se sei membro di uno solo, non serve.

## Ruoli in un progetto

| Può | `project-admin` | `scanner` | `viewer` |
|---|:-:|:-:|:-:|
| Leggere target, scansioni, report, policy, documenti VEX e di [contesto](contesto.md) | ✅ | ✅ | ✅ |
| Avviare scansioni, e annullare le proprie | ✅ | ✅ | |
| Modificare i target | ✅ | solo aggiunti da una scansione | |
| Annullare ed eliminare qualsiasi scansione | ✅ | | |
| Modificare impostazioni, policy, documenti VEX e di contesto | ✅ | | |
| Gestire membri, chiavi, credenziali git e [webhook](notifiche.md) | ✅ | | |

## Ruoli amministrativi

| Ruolo | Può |
|---|---|
| `system-admin` | Tutto: progetti, utenti, ruoli, audit. |
| `security-admin` | Scrivere le policy del server e approvare le eccezioni; leggere tutti i progetti. |
| `user-admin` | Creare, disabilitare e reimpostare gli utenti senza ruolo amministrativo. Non vede i progetti. |
| `auditor` | Leggere tutti i progetti, gli utenti e l'audit. |

Chi non ne ha vede solo i progetti di cui è membro. Per gli altri un progetto non esiste: la risposta è `404`. L'ultimo `system-admin` attivo non si può togliere.

## Ruoli per gruppo

Un ruolo si può dare a un gruppo dell'[identity provider](../integrazioni/oidc.md) o della [directory LDAP](../integrazioni/ldap.md) invece che a ogni persona.

```sh
chark -p shop member set-group ldap:developers scanner     # su un progetto
chark group set-role oidc:security security-admin          # sul server
chark whoami                                               # i tuoi gruppi e cosa ti danno
```

- Chi è in più gruppi, o ha anche un ruolo suo, li somma; su un progetto conta il più alto.
- Un cambio di ruolo vale dalla richiesta successiva. I gruppi si leggono all'accesso e, con LDAP, ogni 15 minuti.
- Tieni almeno un `system-admin` con password: chark rifiuta di togliere l'ultimo, e quelli per gruppo non contano.

## API key

Per le automazioni. Una chiave appartiene a un progetto, è `scanner` o `viewer`, e scade dopo 90 giorni salvo quanto indicato con `--ttl`.

```sh
chark key create ci --ttl 720h
chark key rotate KEY_ID --grace 24h      # la vecchia funziona ancora un giorno
chark key revoke KEY_ID                  # subito
```

Le chiavi di un utente disabilitato continuano a funzionare, perché appartengono al progetto: se serve, revocale.

## Impostazioni di un progetto

```sh
chark project update shop \
  --exclude 'testdata/**' --disable-plugin npm --max-depth 4 --retention-days 90
```

| Impostazione | Effetto |
|---|---|
| `--exclude` | Percorsi da non scansionare. |
| `--disable-plugin` | Plugin da non usare. Un progetto non può attivare quelli spenti nel server. |
| `--max-depth` | Annidamento minore degli archivi. |
| `--retention-days` | Elimina le scansioni dopo quel numero di giorni dalla fine. |

!!! warning "La conservazione vale anche per le scansioni vecchie"
    Entro un minuto vengono eliminate quelle che hanno già superato il limite. Un progetto archiviato non perde nulla.

`chark project archive` rende un progetto di sola lettura, `delete` lo elimina con tutto il contenuto.

## Audit

```sh
chark audit                  # dai più recenti
chark audit -p shop -n 200
```

Contiene ogni modifica, con chi, quando e da dove, insieme ai login e alle richieste rifiutate per mancanza di permessi. Il database rifiuta di modificare o eliminare gli eventi.
