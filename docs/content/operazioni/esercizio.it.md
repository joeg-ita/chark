---
title: "Esercizio del server chark: metriche, backup, dimensioni"
description: "Metriche Prometheus, backup e ripristino, conservazione delle scansioni, aggiornamenti e dimensionamento misurato di un server chark in produzione."
---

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
- Ogni scansione ha il suo processo, di al massimo `scan.max_memory`: dai alla macchina quella memoria per ogni worker, più 512 MB per il server. Una scansione oltre il limite fallisce, e lo dice; così anche una che il sistema ferma perché la memoria è finita.
- L'artefatto è eliminato alla fine della scansione. I grafi restano in PostgreSQL: limitali con [`--retention-days`](../guida/progetti.md).

### Quanto può fare { #capacity }

Misurato su un portatile del 2017 con due core (Intel i5-7200U), 8 GB di memoria, e PostgreSQL sulla stessa macchina:

| Artefatto | Tempo di una scansione, un worker | Risultato nel database |
|---|---|---|
| `go.mod` di chark | 0,1 s | 4 kB |
| Immagine Alpine, 8 MB | 0,2 s | 3 kB |
| Programma Go, 59 MB | 0,7 s | 10 kB |
| Immagine Python su Debian, 128 MB | 2,6 s | 43 kB |
| Jenkins, 54 MB con le sue librerie Java | 4,1 s | 26 kB |

- **Scansioni**: un misto dei cinque in parti uguali fa circa 2.100 scansioni all'ora con un worker, e 2.200 con due. Una scansione usa già più di un core: aggiungi worker solo dove ci sono più core.
- **Memoria**: il processo di una scansione ha usato meno di 100 MB, il server 170 MB. Applicazioni con molte più dipendenze ne richiedono di più.
- **Database**: 300 MB per le vulnerabilità di cinque ecosistemi, poi circa 20 kB per ogni scansione di questo misto. Con 20.000 scansioni era di 700 MB; `pg_dump -Fc` ha impiegato 45 secondi e `pg_restore -j 2` 22 secondi.

Per misurare la tua macchina con i tuoi artefatti, avvia un server **di prova** ed esegui `go run ./cmd/chark-load -h` nel repository: crea progetti e riempie la coda.

## Molti progetti { #quotas }

I progetti fanno a turno: un worker libero prende una scansione del progetto che ne ha meno in corso, e a parità di quello che aspetta da più tempo. Chi chiede cento scansioni non ferma chi ne chiede una.

| Chiave | Limita, per ogni progetto |
|---|---|
| `scan.project_queue` | Le scansioni in attesa: 50 delle 100 di `scan.queue`. |
| `uploads.project_total` | La dimensione dei suoi upload, in attesa o in scansione: 10 dei 20 GiB di `uploads.max_total`. |
| `scan.project_workers` | Le scansioni contemporanee, su tutti i server insieme. Nessun limite di default: i worker liberi non farebbero nulla. |

Oltre un limite, una nuova scansione riceve `429` con `Retry-After`, e il messaggio dice se è piena la coda di tutti o quella del progetto.

## Più server

Servono lo stesso database, la stessa `data_dir` (un filesystem condiviso) e lo stesso `secrets_key_file`. Ognuno può ricevere una richiesta o eseguire una scansione.

## Backup

| Cosa | Perché |
|---|---|
| Il database, con `pg_dump` | Progetti, utenti, scansioni, audit e dati sulle vulnerabilità. |
| `secrets_key_file`, in un altro posto | Senza, i token git nel backup non si possono leggere. Con lei, chi ha il backup può farlo. |
| `chark-server.yml` e i suoi file | Configurazione, profili, segreto del client OIDC, password per la directory. |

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
