# Esercizio del server

## Stato e metriche

| Indirizzo | Dice |
|---|---|
| `/healthz` | Il processo è vivo. |
| `/readyz` | Può lavorare: il database risponde. |
| `/metrics` | Metriche Prometheus, sull'indirizzo separato `metrics_listen`. |

```yaml title="chark-server.yml"
metrics_listen: 127.0.0.1:9090        # senza autenticazione: tienilo su una rete interna
```

| Metrica | Cosa osservare |
|---|---|
| `chark_scans_queued`, `chark_scans_running` | Una coda che non si svuota: più `scan.workers`, o un altro server. |
| `chark_scans_total`, `chark_scan_duration_seconds` | Scansioni fallite, e più lunghe del solito. |
| `chark_scans_expired_total` | Scansioni eliminate dalla conservazione. |
| `chark_rechecks_total` | Risultati [ricontrollati](../guida/vulnerabilita.md#recheck): `changed`, `unchanged`, `failed`. |
| `chark_webhook_deliveries_total` | Messaggi ai [webhook](../guida/notifiche.md): `delivered`, `retried`, `failed`. |
| `chark_http_requests_total`, `chark_http_request_duration_seconds` | Errori e lentezza dell'API. |
| `chark_database_up` | `0`: il database non risponde. |
| `chark_build_info`, `chark_goroutines`, `chark_memory_bytes` | Versione e stato del processo. |

Le etichette non contengono mai nomi di progetti, utenti o target.

## Disco e memoria

- `uploads.max_total` limita solo gli upload in attesa. Ogni worker può usare anche `scan.max_total_bytes` per un upload, o circa due volte `git.max_size` per un clone.
- L'artefatto è eliminato alla fine della scansione. I grafi restano in PostgreSQL: limitali con [`--retention-days`](../guida/progetti.md).
- Con la coda piena, una nuova scansione riceve `429` con `Retry-After`.

## Più server

Servono lo stesso database, la stessa `data_dir` (un filesystem condiviso) e lo stesso `secrets_key_file`. Ognuno può ricevere una richiesta o eseguire una scansione.

## Backup

| Cosa | Perché |
|---|---|
| Il database, con `pg_dump` | Progetti, utenti, scansioni, audit e dati sulle vulnerabilità. |
| `secrets_key_file`, in un altro posto | Senza, i token git nel backup non si possono leggere. Con lei, chi ha il backup può farlo. |
| `chark-server.yml` e i suoi file | Configurazione, profili, segreto del client OIDC. |

`data_dir` contiene solo lavoro in corso.

## Fermare e aggiornare

Con `SIGTERM` il server smette di accettare richieste e lascia 20 secondi alle scansioni in corso; le altre tornano in coda.

Lo schema del database si aggiorna quando parte la versione nuova, o prima con `chark-server migrate`. Un server rifiuta un database più recente di sé, quindi **fai prima un backup**: per tornare indietro va ripristinato.

## Quando qualcosa non va

| Problema | Cosa fare |
|---|---|
| Nessuno riesce a entrare | `chark-server admin reset-password UTENTE`, sulla macchina del server. |
| Non ci sono più amministratori | `chark-server admin create UTENTE`. |
| Una scansione non trova vulnerabilità | `chark-server vulndb status`: ci sono i dati di quell'ecosistema? |
| Un clone è rifiutato | L'host ha un indirizzo privato: aggiungilo a `git.private_hosts`. Con un'autorità interna, imposta `SSL_CERT_FILE`. |
| È trapelata una chiave | `chark key revoke KEY_ID`, poi `chark audit -p PROGETTO`. |
