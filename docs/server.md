# chark server: API, progetti, credenziali e ruoli

Stato: **S1, S2, S3 e S4 completate** (identità, ruoli, API di amministrazione e di scansione, `chark-server`, CLI client); S5 completata (conservazione, metriche, immagine container). Un progetto contiene più repository e artefatti, i **target**. S6 completata (accesso con un provider OIDC).

chark diventa un server API. Il motore di scansione gira solo nel server; la CLI è un client che invia l'artefatto, segue la scansione e scarica i report.

## 1. Decisioni

| Tema | Decisione | Motivo |
|---|---|---|
| Binari | Due, nello stesso modulo: `chark-server` e `chark` (client) | Il client resta piccolo e non contiene motore, plugin né database |
| Dove avviene la scansione | Nel server; il client carica un file o una directory, oppure indica l'URL di un repository git | Risultati uniformi: stessi plugin, stesso database delle vulnerabilità, stesse policy |
| Scansione locale senza server | Non prevista | Un solo percorso da mantenere e verificare |
| Esecuzione | Asincrona, con coda in PostgreSQL (`FOR UPDATE SKIP LOCKED`) e worker nel processo del server | Una scansione può durare più di una richiesta HTTP; nessun broker aggiuntivo |
| Persistenza | PostgreSQL >= 16 con `github.com/jackc/pgx/v5`, artefatti in attesa su disco | Concorrenza reale e più istanze del server; driver in Go puro |
| Repository git | `github.com/go-git/go-git/v5`, clone nel server | Go puro: niente binario `git`, hook o configurazione di sistema, e controllo delle connessioni |
| API | REST JSON sotto `/api/v1`, `net/http`, contratto OpenAPI 3.1 | Nessun framework, client generabili |
| Persone | Utenti locali con password e sessione, oppure un provider OIDC | Il server funziona da solo |
| Automazioni | API key legate a un solo progetto | Una chiave compromessa espone un solo progetto |

## 2. Entità

- `User`: username, hash della password, ruolo globale facoltativo, stato attivo/disabilitato.
- `Project`: `slug` univoco e immutabile, nome, impostazioni di scansione, stato attivo/archiviato. Un progetto archiviato è in sola lettura.
- `Target`: ciò che si scansiona in un progetto, che ne contiene quanti ne servono: `slug` univoco nel progetto e immutabile, nome e, se è un repository, URL e ref predefinito. Un target senza repository riceve solo upload; uno con repository accetta entrambi (per esempio il checkout della CI). Membri, API key, credenziali git e impostazioni restano del progetto e valgono per tutti i suoi target.
- `Membership`: utente, progetto, ruolo di progetto (uno solo per coppia).
- `APIKey`: progetto, nome, ruolo (`scanner` o `viewer`), prefisso, hash, scadenza, ultimo uso, revoca, autore.
- `Session`: utente, hash del token, scadenza.
- `GitCredential`: progetto, host, username, token cifrato, autore. Serve per i repository privati.
- `Scan`: progetto, target, autore (utente o chiave), nome di ciò che è stato scansionato, origine (upload con SHA-256, oppure URL git, ref richiesto e commit risolto), opzioni, stato, tempi, errore, risultato `chark-json`.
- `AuditEvent`: istante, attore, azione, oggetto, esito, indirizzo remoto. Solo aggiunta: un trigger del database rifiuta modifiche e cancellazioni.

## 3. Ruoli

### Ruoli amministrativi globali

| Ruolo | Può |
|---|---|
| `system-admin` | Tutto: progetti, utenti, ruoli globali, credenziali, impostazioni, audit |
| `user-admin` | Creare, disabilitare e reimpostare gli utenti senza ruolo globale. Non assegna ruoli globali e non accede ai progetti |
| `auditor` | Leggere tutti i progetti, le scansioni, gli utenti e l'audit. Nessuna scrittura |

Un utente senza ruolo globale vede solo i progetti di cui è membro.

### Ruoli di progetto

| Permesso | `project-admin` | `scanner` | `viewer` |
|---|:-:|:-:|:-:|
| Leggere progetto, target, scansioni e report | ✅ | ✅ | ✅ |
| Leggere documenti VEX e policy | ✅ | ✅ | ✅ |
| Modificare documenti VEX e policy, provare una policy | ✅ | | |
| Avviare scansioni e annullare le proprie | ✅ | ✅ | |
| Creare, modificare ed eliminare i target | ✅ | (solo aggiunti da una scansione) | |
| Annullare ed eliminare qualsiasi scansione | ✅ | | |
| Modificare nome e impostazioni del progetto | ✅ | | |
| Gestire membri, API key e credenziali git | ✅ | | |

Regole:

- Solo `system-admin` crea, archivia ed elimina progetti; alla creazione può indicare il primo `project-admin`.
- Una API key non può avere ruoli amministrativi, quindi non può emettere altre chiavi.
- Nessuno può assegnare un ruolo globale tranne `system-admin`; `user-admin` non può modificare utenti con un ruolo globale, nemmeno sé stesso, salvo cambiare la propria password.
- L'ultimo `system-admin` attivo non può essere rimosso, declassato o disabilitato (`409`).
- In un progetto archiviato nessuno può scrivere, nemmeno `system-admin`, che però può riattivarlo. La revoca di una API key resta possibile.
- L'autorizzazione è negata di default e decisa in un solo punto, `authz.Can(principal, permission, project)`. Ogni rotta dichiara il permesso richiesto; una rotta senza dichiarazione impedisce l'avvio.
- Un progetto non visibile al chiamante risponde `404`, non `403`, per non rivelarne l'esistenza.

## 4. Autenticazione e credenziali

Tutte le richieste usano `Authorization: Bearer <token>`.

- **API key**: `chark_<id>_<segreto>`, segreto di 256 bit da `crypto/rand`. Nel database c'è solo lo SHA-256 (sufficiente per un segreto casuale di questa entropia), confrontato a tempo costante. Il valore completo è restituito **una sola volta**, alla creazione. Scadenza predefinita 90 giorni, massimo configurabile.
- **Rotazione**: crea una chiave nuova con lo stesso ruolo; la vecchia resta valida per un periodo di tolleranza (predefinito 24 ore, 0 per revocarla subito). La revoca ha effetto dalla richiesta successiva.
- **Password**: argon2id, minimo 12 caratteri. Limite di tentativi per utente (10) e per indirizzo (50) ogni 15 minuti, contati nel database e quindi validi per tutte le istanze; stesso errore e tempi simili per utente inesistente e password errata.
- **Sessione**: token opaco casuale salvato come hash, durata predefinita 12 ore. Cambio password, reset e disabilitazione dell'utente revocano le sessioni.
- **Provider OIDC** (facoltativo, `auth.oidc`): `chark login` senza utente apre il browser sul provider e riceve il codice su `http://127.0.0.1:<porta>/callback` (RFC 8252, con PKCE, `state` e `nonce`). Il codice va al server, che lo scambia: né il segreto del client né i token del provider arrivano al client. Il server accetta solo quell'indirizzo di ritorno e risponde con una normale sessione.
- **Identità OIDC**: la coppia issuer e subject, registrata al primo accesso. Il nome serve solo quella volta, per trovare un utente creato con `--oidc` (senza password e senza identità) o, con `create_users`, per crearne uno senza ruoli. Un utente con password non viene mai assegnato a chi arriva dal provider. Un'email vale come nome solo se il provider la dichiara verificata. `PUT .../oidc` toglie la password e dimentica l'identità; una nuova password fa il contrario. In entrambi i casi le sessioni finiscono.
- Il provider è contattato solo quando serve: se non risponde il server parte lo stesso e l'accesso dà `503`. I gruppi del provider non danno ruoli. Chi viene rimosso dal provider conserva la sessione aperta fino alla scadenza.
- **Le API key emesse da un utente disabilitato restano valide**, perché appartengono al progetto; l'autore resta visibile per poterle revocare.
- **Primo amministratore**: `chark-server admin create <username>` sulla macchina del server, password letta da terminale o stdin. Nessuna credenziale predefinita.
- Token, password e header `Authorization` non compaiono mai in log, errori o audit.

**Trasporto**: TLS nel server (`tls.cert`, `tls.key`), con lo scambio di chiavi ibrido X25519MLKEM768 di Go. Senza TLS il server ascolta solo su loopback, salvo `insecure_http: true` esplicito per l'uso dietro un reverse proxy. Il client rifiuta di inviare credenziali in HTTP a un host non loopback.

## 5. API v1

| Metodo e percorso | Permesso |
|---|---|
| `GET /healthz`, `GET /readyz` | pubblico, senza dettagli |
| `GET /api/v1/openapi.json`, `GET /api/v1/version` | pubblico |
| `POST /api/v1/auth/login` | pubblico, con limite di tentativi |
| `GET, POST /api/v1/auth/oidc` | pubblico: dati per il browser; scambio del codice, con limite di tentativi |
| `POST /api/v1/auth/logout`, `PUT /api/v1/auth/password` | utente autenticato |
| `GET /api/v1/me` | autenticato: identità, ruoli, progetti |
| `GET /api/v1/plugins` | autenticato |
| `GET, POST /api/v1/users` · `GET, PATCH /api/v1/users/{user}` | lettura: `system-admin`, `user-admin`, `auditor`; scrittura: `system-admin`, `user-admin` |
| `PUT /api/v1/users/{user}/password` · `PUT /api/v1/users/{user}/oidc` | `system-admin`, `user-admin` |
| `PUT, DELETE /api/v1/users/{user}/role` | `system-admin` |
| `GET /api/v1/projects` | autenticato: solo i progetti visibili |
| `POST /api/v1/projects` · `DELETE /api/v1/projects/{project}` | `system-admin` |
| `POST /api/v1/projects/{project}/archive` · `/unarchive` | `system-admin` |
| `GET /api/v1/projects/{project}` | `viewer` |
| `PATCH /api/v1/projects/{project}` | `project-admin` |
| `GET /api/v1/projects/{project}/members` | `project-admin`, `auditor` |
| `PUT, DELETE /api/v1/projects/{project}/members/{user}` | `project-admin` |
| `GET /api/v1/projects/{project}/keys` | `project-admin`, `auditor` (mai il segreto) |
| `POST /api/v1/projects/{project}/keys` · `POST .../keys/{key}/rotate` · `DELETE .../keys/{key}` | `project-admin` |
| `GET /api/v1/projects/{project}/git-credentials` | `project-admin`, `auditor` (mai il token) |
| `PUT, DELETE /api/v1/projects/{project}/git-credentials/{host}` | `project-admin` |
| `GET /api/v1/projects/{project}/targets` · `GET .../targets/{target}` | `viewer` (con l'ultima scansione) |
| `POST /api/v1/projects/{project}/targets` · `PATCH, DELETE .../targets/{target}` | `project-admin` |
| `GET /api/v1/projects/{project}/scans[?target=]` | `viewer` |
| `POST /api/v1/projects/{project}/scans` | `scanner` |
| `GET /api/v1/projects/{project}/scans/{scan}` | `viewer` |
| `POST /api/v1/projects/{project}/scans/{scan}/cancel` | `scanner` (le proprie), `project-admin` |
| `DELETE /api/v1/projects/{project}/scans/{scan}` | `project-admin` |
| `GET /api/v1/projects/{project}/scans/{scan}/reports/{format}` | `viewer` |
| `GET /api/v1/projects/{project}/scans/{scan}/diff/{base}` | `viewer`: cosa cambia da `base` a `scan` |
| `GET /api/v1/projects/{project}/scans/{scan}/policy` | `viewer`: esito delle policy del progetto |
| `POST /api/v1/projects/{project}/scans/{scan}/policy` | `project-admin`: prova una policy senza salvarla |
| `GET /api/v1/projects/{project}/policies` · `PUT, DELETE .../policies/{name}` | lettura `viewer`, scrittura `project-admin` |
| `GET /api/v1/projects/{project}/vex[/{name}]` · `PUT, DELETE .../vex/{name}` | lettura `viewer`, scrittura `project-admin` |
| `GET /api/v1/audit` | `system-admin`, `auditor` |

`system-admin` ha tutti i permessi; `auditor` ha quelli di lettura su ogni progetto. Il ruolo indicato è il minimo.

Convenzioni: errori `application/problem+json` (RFC 9457) con un `code` stabile e l'ID della richiesta; liste paginate con cursore; campi JSON sconosciuti rifiutati con `400`. Un cambio incompatibile richiede `/api/v2`. Ogni modifica e il suo evento di audit sono salvati nella stessa transazione; anche le richieste di modifica rifiutate con `403` sono registrate.

## 6. Scansione

1. `POST .../scans` accetta due forme. Per un repository git il corpo è `application/json` (`{"git": {"url", "ref"}, ...}`), vedi sotto. Per un upload è `multipart/form-data`: prima la parte `request` (JSON: `target` facoltativo, `name`, `kind` = `file` o `directory`, opzioni), poi la parte `artifact`, scritta su disco in streaming calcolando lo SHA-256. Risposta `202` con ID e `Location`.
2. Una directory è inviata come `tar.gz`; il server la estrae in una directory temporanea e la apre con la source `dir`, così i percorsi nel grafo sono quelli della directory originale. Il client applica `exclude` **prima** dell'invio e non segue i link simbolici.
3. Stati: `queued` → `running` → `succeeded` | `failed` | `canceled`. I worker sono limitati da `scan.workers`; con la coda piena la risposta è `429` con `Retry-After`.
4. Un worker rinnova periodicamente il possesso della scansione. Se l'istanza si ferma, alla scadenza la scansione torna in coda una sola volta, poi diventa `failed`.
5. Si salva il grafo `chark-json`; ogni report è generato su richiesta dai reporter attivi. Un formato sconosciuto risponde `404`, una scansione non conclusa `409`.
6. L'artefatto, o il clone, è eliminato al termine della scansione. I file lasciati da un'istanza interrotta sono rimossi dalle altre, o al riavvio. I risultati seguono la conservazione del progetto, `retentionDays` (predefinita: nessuna scadenza): le scansioni concluse da più giorni sono eliminate, con un evento di audit `scan.expire`. Un progetto archiviato non perde nulla. **Impostarla ha effetto entro un minuto anche sulle scansioni già presenti.**

### Target di una scansione

- Con `target` la scansione va a quel target, aggiunto al progetto se manca. Con il solo `target` si clona il repository registrato, al suo ref o a quello indicato in `git.ref`.
- Senza `target`, un URL git va al target che ha già quel repository (`.git`, `/` finale e maiuscole dell'host non contano). Altrimenti il nome è ricavato dal repository, dal file senza estensione o dalla directory: `App.jar` → `app`.
- Un nome che contiene la versione (`app-1.2.3.jar`) darebbe un target per versione: in quel caso va indicato `target`.
- Un URL che finirebbe sul target di un altro repository con lo stesso nome risponde `409`: va scelto un altro nome. Un target aggiunto da una scansione non ne conserva il ref.
- Eliminare un target elimina le sue scansioni; con una scansione in corso risponde `409`.

### Repository git

- Il worker clona `url` con profondità 1 al `ref` indicato (branch, tag o commit; predefinito il branch principale), poi apre la directory con la source `dir`. `.git` è sempre escluso.
- Se il server git non consente di scaricare direttamente un commit, la scansione fallisce con un errore che lo spiega.
- Il commit risolto è salvato nella scansione, così il risultato è riproducibile e la SBOM può riportare il riferimento VCS.
- Submodule e Git LFS non vengono scaricati; se presenti, la scansione riporta un warning.
- **Solo `https://`.** Sono rifiutati `file`, `git`, `http`, `ssh`, la forma `git@host:...` e gli URL che contengono credenziali. SSH con deploy key potrà arrivare dopo.
- **Protezione da SSRF**: il server si connette solo a indirizzi pubblici. Il controllo avviene sull'indirizzo IP al momento della connessione, quindi vale anche per redirect e DNS rebinding. Loopback, reti private, link-local e metadata cloud sono bloccati, salvo gli host elencati in `git.private_hosts`. Con `git.allowed_hosts` non vuoto sono ammessi solo quegli host.
- Le credenziali dei repository privati si configurano per progetto e host, e vengono inviate solo a quell'host, mai dopo un redirect verso un altro. Il token deve essere riutilizzabile, quindi non può essere un hash: è cifrato con AES-256-GCM e una chiave letta da `secrets_key_file`, fuori dal database. L'API non lo restituisce mai. Senza chiave configurata la funzione è disabilitata.
- Il clone rispetta durata massima e `git.max_size`; superato il limite è interrotto ed eliminato.
- I link simbolici non vengono creati. Submodule, file LFS e link sono contati nei warning della scansione.
- Il server si collega direttamente: le variabili `HTTPS_PROXY` sono ignorate, perché un proxy aggirerebbe il controllo degli indirizzi. Una CA aziendale si aggiunge con `SSL_CERT_FILE`.
- È l'unica fase della scansione che usa la rete, e può essere spenta con `git.enabled: false`.

### Vincoli di sicurezza

- L'API **non accetta percorsi del server**. L'unico URL ammesso è quello di un repository git, con i limiti qui sopra.
- Le opzioni per scansione possono solo restringere i limiti del server (`max_depth`, dimensioni, durata). `parallelism` è solo del server.
- Un progetto può disabilitare i plugin attivi nel server, non attivarne altri; la configurazione dei plugin, e in particolare `external.command`, sta solo nel file del server.
- Valgono i limiti anti zip bomb del motore, più dimensione massima dell'upload (`413`), durata massima e spazio totale su disco.
- Ogni scansione usa una propria istanza dei plugin e una propria directory temporanea.

## 7. Server (`cmd/chark-server`)

```
chark-server serve                     avvia API e worker
chark-server admin create USERNAME     crea un system-admin
chark-server admin reset-password USERNAME
chark-server config init|validate
chark-server migrate                   applica le migrazioni dello schema
chark-server vulndb update|status      database delle vulnerabilità
chark-server vulndb keygen|export|import|verify   snapshot firmati per i server senza Internet
chark-server version
```

`chark-server.yml` (chiavi sconosciute = errore):

```yaml
listen: 127.0.0.1:8080
database: {url_file: /etc/chark/database-url, max_conns: 10}   # oppure CHARK_DATABASE_URL
data_dir: /var/lib/chark        # artefatti in attesa e cloni, permessi 0700
secrets_key_file: ""            # chiave AES per le credenziali git
tls: {cert: "", key: ""}
insecure_http: false
metrics_listen: ""              # indirizzo di /metrics, senza autenticazione
trusted_proxies: []             # reti di cui si accetta X-Forwarded-For
auth:
  session_ttl: 12h
  api_key_default_ttl: 2160h
  api_key_max_ttl: 8760h
  oidc: {issuer: "", client_id: "", client_secret_file: "", username_claim: preferred_username, scopes: [profile, email], create_users: false, redirect_port: 0}   # segreto anche in CHARK_OIDC_CLIENT_SECRET
uploads: {max_size: 2GiB, max_total: 20GiB}
scan: {workers: 2, queue: 100, timeout: 30m, max_depth: 8}
git: {enabled: true, allowed_hosts: [], private_hosts: [], max_size: 2GiB}
vulndb: {update_every: 0s, ecosystems: [maven, golang, pypi, npm]}   # più osv_url, kev_url, epss_url, nvd_url, euvd_url per un mirror; "" spegne una fonte
plugins: {}
```

Il database delle vulnerabilità si carica con `chark-server vulndb update`, oppure da solo con `vulndb.update_every` (24h in `deploy/chark-server.yml`, spento per default perché scarica circa 600 MB la prima volta, di cui 260 dal NVD e contatta servizi esterni). L'ora dell'ultimo controllo è nel database: più istanze si dividono il lavoro. I download rispettano il proxy dell'ambiente (`HTTPS_PROXY`). Una scansione usa i dati presenti in quel momento, o quelli di una data con `--as-of` (opzione `asOf`): per aggiornarne l'esito va ripetuta. Le versioni dei record non vengono mai eliminate: il database cresce a ogni aggiornamento che cambia qualcosa.

L'URL del database può contenere una password: non è ammesso nel file di configurazione e non compare nei log.

`secrets_key_file` contiene 64 cifre esadecimali (`openssl rand -hex 32`). Cambiare la chiave rende illeggibili le credenziali git già salvate, che vanno reinserite. `uploads.max_total` conta solo gli upload in attesa: estrazioni e cloni in corso occupano altro spazio, al massimo `scan.max_total_bytes` per un upload e circa due volte `git.max_size` per un clone, per ogni worker.

Dietro un reverse proxy va impostato `trusted_proxies`, altrimenti tutti i client condividono lo stesso limite di tentativi di login per indirizzo.

Con `metrics_listen` il server espone `GET /metrics` (formato Prometheus) su un indirizzo separato dall'API: richieste per rotta, scansioni per tipo ed esito, durate, coda, stato del database. Le etichette non contengono nomi di progetti, utenti o target. Non c'è autenticazione: l'indirizzo va tenuto su una rete interna.

L'immagine container (`Dockerfile`, `make image`) contiene solo il programma e i certificati delle CA, e gira come utente 65532 con filesystem in sola lettura. `deploy/compose.yml` la avvia con PostgreSQL. `make image-test` la costruisce, la avvia ed esegue una scansione; è separato da `make check` perché richiede docker.

Migrazioni dello schema all'avvio, in transazione e con un advisory lock, perché più istanze possono partire insieme; il server rifiuta un database più recente di sé. Con SIGTERM smette di accettare richieste, attende le scansioni in corso fino a un limite e rimette in coda le altre.

Più istanze possono condividere lo stesso database se condividono anche `data_dir`, dove si trovano gli upload in attesa.

## 8. CLI (`cmd/chark`)

```
chark login -u USERNAME | logout | whoami | password
chark login [--no-browser]  con il provider OIDC del server
chark scan   <percorso> [-t TARGET]   carica, attende e scrive i report   --no-wait
chark scan   https://host/org/repo.git --ref main   il server clona il repository
chark scan   -t TARGET      scansiona il repository registrato nel target
chark sbom   <percorso>     come scan, CycloneDX JSON su stdout
chark report <scan-id>      scarica i report di una scansione
chark diff   <scan-id> <scan-id>   cosa cambia   --fail-on SEV|kev|crypto: solo sulle novità
chark policy  list|show|set|remove|check   policy in Rego del progetto
chark vex     list|show|set|remove         documenti OpenVEX del progetto
chark scans  list|show|cancel|delete
chark project list|show|create|update|archive|unarchive|delete
chark target  list|show|create|update|delete
chark member  list|set|remove
chark key     list|create|rotate|revoke
chark git-credential list|set|remove     token da terminale o stdin
chark user    list|create [--oidc]|enable|disable|reset-password|set-oidc|set-role
chark audit
chark plugin list
chark config init|validate
chark version
```

- Impostazioni: `--server`, `--project`, oppure `CHARK_SERVER`, `CHARK_PROJECT`, oppure `chark.yml` (`server`, `project`, `exclude`). Precedenza: opzione, ambiente, file.
- Credenziali: `CHARK_API_KEY` per la CI, altrimenti la sessione di `chark login`, salvata per server in `$XDG_CONFIG_HOME/chark/credentials.json` (0600). Mai in `chark.yml`; nessuna opzione accetta segreti, perché sarebbero visibili nella lista dei processi.
- Un argomento che contiene `://` è un URL git, ogni altro è un percorso locale. `--ref` vale solo per i repository. `--target` si può dare anche con `CHARK_TARGET`.
- `-f FORMAT[=FILE]`, `-o` e i codici di uscita `0`, `1`, `2` restano invariati.
- Ctrl-C durante l'attesa annulla la scansione.
- `--json` scrive liste e oggetti in JSON. `chark key create` scrive su stdout solo la chiave.
- Senza progetto indicato si usa quello della API key, o l'unico di cui l'utente è membro.
- **`CHARK_API_KEY` non viene inviata a un server indicato solo da `./chark.yml`** (e non parte nemmeno l'accesso OIDC, che con una sessione aperta nel browser non chiederebbe nulla): quel file può arrivare con il codice da scansionare, e chi lo modifica riceverebbe la chiave. Serve anche `CHARK_SERVER` (o `--server`, `--config`).
- Il client non segue mai i redirect, per lo stesso motivo.

Cambi incompatibili rispetto alla CLI locale precedente: `scan` e `sbom` richiedono un server; `report` accetta l'ID di una scansione e non un file; `--parallelism` e `--source` spariscono; la configurazione di motore e plugin passa da `chark.yml` a `chark-server.yml`.

## 9. Package

```
cmd/chark/  cmd/chark-server/
pkg/api/             tipi delle richieste e risposte (pubblico)
internal/server/     rotte, middleware, handler, OpenAPI
internal/authn/      password, sessioni, API key
internal/oidc/        provider OIDC: indirizzi, scambio del codice, verifica dell'ID token
internal/authz/      ruoli, permessi, Can
internal/store/      interfaccia Store e tipi; store/postgres
internal/gitfetch/   clone, controllo degli host e degli indirizzi
internal/unpack/     scrittura di file non fidati in una directory, con limiti
internal/secrets/    cifratura delle credenziali git
internal/jobs/       coda e worker, usa app ed engine
internal/client/     client HTTP
internal/glob/       pattern di esclusione, uguali in client e motore
internal/metrics/    metriche in formato Prometheus
internal/prompt/     lettura di password e token
internal/cli/        comandi del client
internal/servercli/  comandi di chark-server
```

`internal/cli` e `internal/client` non importano `internal/app`, `internal/engine` né `plugins/`: lo verifica un test sulle dipendenze di `cmd/chark`.

## 10. Test

Ogni funzionalità arriva insieme ai suoi test; un task è concluso solo quando `make check` è verde.

- `make check` = `lint` + `test` + `race` + `cover`. `cover` fallisce se un package con codice scende sotto l'**80%** (esclusi `cmd/*`, che contengono solo `main`, e gli helper di test).
- **Matrice di autorizzazione**: ogni rotta × ogni ruolo globale, di progetto, API key, anonimo e membro di un altro progetto. Una rotta assente dalla matrice fa fallire il test.
- **Contratto**: le rotte registrate coincidono con l'OpenAPI e le risposte sono valide sullo schema.
- **Credenziali**: scadenza, revoca, rotazione, utente disabilitato, segreto assente da database, log e audit, ultimo `system-admin`.
- **Store**: test su un PostgreSQL reale, incluse migrazioni e concorrenza; ogni test usa un proprio schema. `make db-up` avvia il database in un container (podman o docker), `CHARK_TEST_DATABASE_URL` ne indica uno esistente. Senza database `make check` **fallisce**: i test non vengono saltati in silenzio.
- **Git**: branch, tag, commit, repository privato, host non ammesso, redirect verso un indirizzo privato, DNS rebinding, limite di dimensione, URL con credenziali. Si usa un server git HTTPS locale (`gitfetch/gittest`, richiede il programma `git`), senza rete esterna.
- **Job**: coda piena, annullamento, timeout, istanza interrotta, due worker sulla stessa coda, pulizia dei file temporanei.
- **Upload**: oltre il limite, interrotto, tar con `..` o link, zip bomb.
- **End-to-end**: server reale su porta effimera e CLI reale, da `admin create` al report scaricato con una API key. La SBOM di una directory ha gli stessi componenti e percorsi della scansione diretta del motore.
