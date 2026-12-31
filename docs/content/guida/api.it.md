---
title: "Riferimento dell'API HTTP: scansioni, report e OpenAPI 3.1"
description: "Scansiona con curl e consulta ogni rotta del server chark: progetti, scansioni, report, policy e ricerca, con i ruoli richiesti e il documento OpenAPI."
---

# API HTTP

Il client usa solo questa API: tutto ciò che fa, può farlo anche uno script. Il server la descrive in OpenAPI 3.1, sempre aggiornata, su `/api/v1/openapi.json`.

```sh
curl -H "Authorization: Bearer $CHARK_API_KEY" https://chark.example.com/api/v1/me
```

## Scansionare con curl { #curl }

```sh
API=https://chark.example.com/api/v1/projects/shop
AUTH="Authorization: Bearer $CHARK_API_KEY"

# un repository git
curl -H "$AUTH" -H 'Content-Type: application/json' $API/scans \
  -d '{"git": {"url": "https://github.com/acme/api", "ref": "main"}, "target": "api"}'

# un'immagine di un registro
curl -H "$AUTH" -H 'Content-Type: application/json' $API/scans \
  -d '{"image": {"ref": "ghcr.io/acme/shop:1.2"}, "options": {"platform": "linux/amd64"}}'

# un file: la parte "request" viene prima
curl -H "$AUTH" $API/scans \
  -F 'request={"name": "shop.war", "kind": "file", "target": "shop"};type=application/json' \
  -F artifact=@shop.war

# poi, finché lo stato non è "succeeded"
curl -H "$AUTH" $API/scans/SCAN_ID
curl -H "$AUTH" $API/scans/SCAN_ID/reports/cyclonedx-json -o bom.json
```

Una directory si invia come `tar.gz`, con `"kind": "directory"`.

## Convenzioni { #conventions }

- **Autenticazione**: `Authorization: Bearer`, con una API key o il token di una sessione.
- **Errori**: `application/problem+json` (RFC 9457), con un `code` stabile per i programmi e il `requestId` da cercare nel log.
- **Liste**: `limit` e `cursor`; la risposta contiene il cursore della pagina successiva.
- **I campi sconosciuti** nelle richieste sono rifiutati con `400`.
- **Ciò che non puoi vedere non esiste**: `404`, non `403`.
- Un cambio incompatibile avrà un altro prefisso, `/api/v2`.

## Rotte { #routes }

I percorsi vengono dopo `/api/v1`. Il ruolo è il minimo che può usare la rotta: `system-admin` può usarle tutte, `auditor` quelle di lettura. `…` è `/projects/{project}`.

### Scansioni

| Metodo | Percorso | Cosa fa | Ruolo |
|---|---|---|---|
| `GET` | `…/scans` | Le scansioni, dalla più recente; `?target=`. | `viewer` |
| `POST` | `…/scans` | Ne avvia una: `202`, con `Location`. | `scanner` |
| `GET` | `…/scans/{scan}` | Stato e riepilogo. | `viewer` |
| `POST` | `…/scans/{scan}/cancel` | La annulla. | `scanner` per le proprie |
| `DELETE` | `…/scans/{scan}` | La elimina. | `project-admin` |
| `GET` | `…/scans/{scan}/reports/{format}` | Un report; `?profile=` per i profili post-quantum. | `viewer` |
| `GET` | `…/scans/{scan}/diff/{base}` | Cosa è cambiato dalla scansione `base`. | `viewer` |
| `POST` | `…/scans/{scan}/simulate` | Che cosa [cambierebbe](simulazione.md) con altre versioni, `upgrades`, o con quelle da proporre, `suggest`. Non salva nulla. | `viewer` |
| `GET` | `…/scans/{scan}/policy` | Applica le policy del server e del progetto. | `viewer` |
| `POST` | `…/scans/{scan}/policy` | Prova una policy senza salvarla. | `project-admin`, `security-admin` |

### Ricerca

Cercano in ogni progetto che il chiamante può vedere. Vedi [Cercare tra i progetti](ricerca.md).

| Metodo | Percorso | Cosa fa | Ruolo |
|---|---|---|---|
| `GET` | `/search/components` | Chi usa un componente: `?name=`, `version`, `ecosystem`. | chiunque, per i suoi progetti |
| `GET` | `/search/vulnerabilities` | Chi ha una vulnerabilità: `?id=`, `severity`, `exploited=true`. | chiunque, per i suoi progetti |
| `GET` | `/search/crypto` | Chi usa un algoritmo, un certificato o una chiave: `?name=`, `type`, `quantum`, `fingerprint`, `library`. | chiunque, per i suoi progetti |
| `GET` | `/trust` | [Chi si fida di chi](fiducia.md): chiavi condivise, chi ha firmato che cosa, in quale ordine sostituirle. `?project=`, `fingerprint`, `all=true`. | chiunque, per i suoi progetti |

### Progetti

| Metodo | Percorso | Cosa fa | Ruolo |
|---|---|---|---|
| `GET` | `/projects` | Quelli che puoi vedere. | autenticato |
| `POST` | `/projects` | Ne crea uno. | `system-admin` |
| `GET` | `/projects/{project}` | Dati e impostazioni. | `viewer` |
| `PATCH` | `/projects/{project}` | Cambia nome e impostazioni. | `project-admin` |
| `DELETE` | `/projects/{project}` | Lo elimina con tutto il contenuto. | `system-admin` |
| `POST` | `…/archive` | Lo rende di sola lettura. | `system-admin` |
| `POST` | `…/unarchive` | Lo rende di nuovo modificabile. | `system-admin` |
| `GET` | `…/targets` | Repository e artefatti. | `viewer` |
| `POST` | `…/targets` | Ne aggiunge uno. | `project-admin` |
| `GET` | `…/targets/{target}` | Un target e la sua ultima scansione. | `viewer` |
| `PATCH` | `…/targets/{target}` | Cambia nome o repository. | `project-admin` |
| `DELETE` | `…/targets/{target}` | Lo elimina con le sue scansioni. | `project-admin` |
| `GET` | `…/webhooks` | I [webhook](notifiche.md), senza il loro URL. | `project-admin`, `auditor` |
| `PUT` | `…/webhooks/{name}` | Ne aggiunge o cambia uno: ciò che manca resta com'era. | `project-admin` |
| `DELETE` | `…/webhooks/{name}` | Lo elimina con le sue consegne. | `project-admin` |
| `POST` | `…/webhooks/{name}/test` | Invia subito un messaggio di prova. | `project-admin` |
| `GET` | `…/webhooks/{name}/deliveries` | Gli ultimi 50 messaggi. | `project-admin`, `auditor` |
| `GET` | `…/policies` | Le policy, con il testo; anche quelle del server. | `viewer` |
| `PUT` | `…/policies/{name}` | Ne aggiunge o sostituisce una. | `project-admin` |
| `DELETE` | `…/policies/{name}` | Ne toglie una, con le sue eccezioni. | `project-admin` |
| `GET` | `…/exceptions` | Le violazioni accettate. | `viewer` |
| `POST` | `…/exceptions` | Ne accetta una fino a un giorno. | `project-admin`, `security-admin` |
| `DELETE` | `…/exceptions/{exception}` | Ne toglie una. | `project-admin`, `security-admin` |
| `GET` | `…/vex` | I documenti VEX. | `viewer` |
| `GET` | `…/vex/{name}` | Uno, in OpenVEX. | `viewer` |
| `PUT` | `…/vex/{name}` | Ne aggiunge o sostituisce uno. | `project-admin` |
| `DELETE` | `…/vex/{name}` | Ne toglie uno. | `project-admin` |
| `GET` | `…/context` | I documenti che dicono [che cosa protegge la crittografia](contesto.md). | `viewer` |
| `GET` | `…/context/{name}` | Uno, con le sue dichiarazioni. | `viewer` |
| `PUT` | `…/context/{name}` | Ne aggiunge o sostituisce uno. | `project-admin` |
| `DELETE` | `…/context/{name}` | Ne toglie uno. | `project-admin` |

### Accesso a un progetto

| Metodo | Percorso | Cosa fa | Ruolo |
|---|---|---|---|
| `GET` | `…/members` | I membri. | `project-admin`, `auditor` |
| `PUT` | `…/members/{user}` | Ne aggiunge uno o cambia il ruolo. | `project-admin` |
| `DELETE` | `…/members/{user}` | Ne toglie uno. | `project-admin` |
| `GET` | `…/groups` | I gruppi con un ruolo. | `project-admin`, `auditor` |
| `PUT` | `…/groups/{group}` | Dà un ruolo a un gruppo: `oidc:NOME` o `ldap:NOME`. | `project-admin` |
| `DELETE` | `…/groups/{group}` | Lo toglie. | `project-admin` |
| `GET` | `…/keys` | Le API key, senza il valore. | `project-admin`, `auditor` |
| `POST` | `…/keys` | Ne emette una: il valore è solo in questa risposta. | `project-admin` |
| `POST` | `…/keys/{key}/rotate` | La sostituisce. | `project-admin` |
| `DELETE` | `…/keys/{key}` | La revoca. | `project-admin` |
| `GET` | `…/git-credentials` | Gli host git e i registri con un token. | `project-admin`, `auditor` |
| `PUT` | `…/git-credentials/{host}` | Imposta il token. | `project-admin` |
| `DELETE` | `…/git-credentials/{host}` | Lo toglie. | `project-admin` |

### Utenti e audit

| Metodo | Percorso | Cosa fa | Ruolo |
|---|---|---|---|
| `GET` | `/users` | Gli utenti. | `user-admin`, `auditor` |
| `POST` | `/users` | Ne crea uno. | `user-admin` |
| `GET` | `/users/{user}` | Un utente. | `user-admin`, `auditor` |
| `PATCH` | `/users/{user}` | Abilita o disabilita. | `user-admin` |
| `PUT` | `/users/{user}/password` | Reimposta la password. | `user-admin` |
| `PUT` | `/users/{user}/oidc` | Accesso solo con l'identity provider. | `user-admin` |
| `PUT` | `/users/{user}/ldap` | Accesso solo con la directory. | `user-admin` |
| `PUT` | `/users/{user}/role` | Dà un ruolo amministrativo. | `system-admin` |
| `DELETE` | `/users/{user}/role` | Lo toglie. | `system-admin` |
| `GET` | `/groups` | I gruppi con un ruolo amministrativo. | `user-admin`, `auditor` |
| `PUT` | `/groups/{group}` | Ne dà uno a un gruppo. | `system-admin` |
| `DELETE` | `/groups/{group}` | Lo toglie. | `system-admin` |
| `GET` | `/policies` | Le policy del server. | chiunque sia autenticato |
| `PUT` | `/policies/{name}` | Ne aggiunge o sostituisce una. | `security-admin` |
| `DELETE` | `/policies/{name}` | Ne toglie una, con le sue eccezioni. | `security-admin` |
| `GET` | `/audit` | Gli eventi, dai più recenti; `?project=`. | `auditor` |

### Sessione e server

| Metodo | Percorso | Cosa fa | Ruolo |
|---|---|---|---|
| `POST` | `/auth/login` | Apre una sessione con una password. | chiunque |
| `GET` | `/auth/oidc` | Come accedere con il provider. | chiunque |
| `POST` | `/auth/oidc` | Apre una sessione con un codice del provider. | chiunque |
| `POST` | `/auth/logout` | Chiude la sessione. | utente, non una chiave |
| `PUT` | `/auth/password` | Cambia la propria password. | utente, non una chiave |
| `GET` | `/me` | Identità, ruoli e progetti. | autenticato |
| `GET` | `/plugins` | Plugin e formati del server. | autenticato |
| `GET` | `/version` | Versione del server. | chiunque |
| `GET` | `/openapi.json` | Il documento OpenAPI. | chiunque |

Senza prefisso ci sono `GET /healthz` e `GET /readyz`, aperte a chiunque.
