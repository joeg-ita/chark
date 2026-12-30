# CLAUDE.md

Guida per Claude Code (claude.ai/code) quando lavora su questo repository.

# Progetto chark

chark è un server API Go (`chark-server`), interrogato da una CLI (`chark`), che scansiona una codebase o un artefatto compilato (jar, war, ear, wheel, binari Go, archivi) e produce SBOM, CBOM, vulnerabilità, VEX e readiness post-quantum da un unico grafo. La documentazione è il sito in `docs/` (<https://joeg-ita.github.io/chark/>); le regole per scriverla sono in [docs/README.md](docs/README.md). Analisi di mercato, specifica del server e roadmap originali restano nella storia di git (`git show 3332793:docs/architettura.md`). L'architettura a plugin riprende quella di [manent](https://github.com/manent-deployer/manent).

**Stato**: tutte le fasi della roadmap (S0–S6, M0–M5) sono completate, e così la fase 1 (release firmate). La fase 2 (ricontrollo, notifiche, ricerca tra progetti) e la fase 3 (immagini container, processo isolato, quote, Helm, prove di carico) sono complete, come la fase 4 (gruppi OIDC e LDAP, policy del server, eccezioni, interfaccia web). Aggiornare questo file a ogni fase conclusa.

## Requisiti tecnici

- Go >= 1.27, modulo `github.com/joeg-ita/chark`, licenza Apache 2.0.
- Righe di comando: `github.com/jessevdk/go-flags` (`internal/cli`, `internal/servercli`); configurazione YAML in `internal/config`: `chark-server.yml` (server, motore, plugin) e `chark.yml` (client). Chiavi sconosciute = errore.
- Binario statico: niente cgo (`CGO_ENABLED=0`). Le dipendenze nuove devono essere in Go puro.
- Codice, commenti, messaggi e README in inglese; questo file e `docs/README.md` in italiano; le pagine di `docs/content` in entrambe le lingue (`pagina.md` inglese, `pagina.it.md` italiano).
- Chi cambia un comando, una rotta, la configurazione o un comportamento descritto aggiorna le pagine nelle due lingue nello stesso task: i test `TestDocs…` controllano comandi, rotte e configurazione, `make docs` link e ancore. Un push su `master` pubblica il sito (`.github/workflows/docs.yml`).

## Architettura

Flusso: `cli` → API → `jobs` → `app.Activate` (plugin da default, `chark-server.yml`, disabilitati dal progetto) → `engine.Run` → `Source.Open` → visita unica del `Tree` → `Cataloger`/`CryptoDetector` per ogni file con `Match` → `Analyzer` in ordine topologico → `Reporter`.

- `pkg/plugin`, `pkg/model` e `pkg/api` sono gli unici package pubblici: i plugin esterni dipendono solo dai primi due. `pkg/plugin/plugintest` serve a testare un plugin senza il motore. Un cambio incompatibile di `pkg/model` richiede di incrementare `model.SchemaVersion` (formato `chark-json`).
- `internal/app` è l'unico punto di composizione: un nuovo plugin built-in si aggiunge in `builtin` con `plugin.Info` (`DefaultEnabled` false per i plugin che usano la rete o sono costosi). `Registry.Activate` rifiuta una factory che restituisce un plugin con un nome diverso.
- Un plugin può implementare più tipi (`plugin.Kinds`). Configurazione: `plugin.DecodeConfig` con campi sconosciuti = errore; la chiave `enabled` è riservata a chark.
- **Motore** (`internal/engine`):
  - `walk` lancia una goroutine per file solo se il semaforo ha posto, altrimenti lavora inline: le visite annidate non aspettano mai uno slot, quindi non c'è deadlock. Non introdurre attese bloccanti sul semaforo.
  - Gli archivi (estensioni zip in `defaultArchiveExt` più `scan.archive_extensions`, tar, tgz) sono riaperti come sotto-`Tree` dopo i plugin, con `Location` + `!/`. Limiti: `max_depth`, `max_file_size`, `max_nested_size`, `max_total_bytes` (budget globale contro le zip bomb, conteggiato in `nestedBytes`). I tar vengono estratti in una directory temporanea: solo file regolari con nomi validi (`fs.ValidPath`), niente link.
  - `input.ReaderAt` usa direttamente l'`*os.File` se il file è su disco, altrimenti bufferizza (in memoria fino a 64 MiB, poi file temporaneo), dentro i limiti. Ogni risorsa va registrata in `closers`.
  - Un errore o un panic di un plugin diventa un `Warning`, mai un errore della scansione.
  - Dopo la visita: `addRoot` (componente `root` = target), `linkContainment` (relazione `contains` dall'archivio più vicino che ha un componente, altrimenti dal root; i componenti con un genitore esplicito `contains`/`dependsOn` non vengono ricollegati; i componenti `IDManifest` non fanno da contenitore), poi `Normalize` (ordinamento deterministico e deduplica delle relazioni) prima degli analyzer e di nuovo alla fine: i file sono letti in parallelo e nessun risultato deve dipendere dal loro ordine.
- **ID stabili**: `model.ComponentID` = hash di purl (o ecosistema/gruppo/nome@versione), prima location e plugin. Stesso input → stessi ID e stesso ordine (`TestDeterministic`): serve per `diff` e per i `bom-ref`.
- **Cataloger**: `Match` deve essere economico e non leggere il contenuto (c'è `FileInfo.Header`, 512 byte). Ogni componente riporta `Identified` (metodo e confidenza). Non inventare purl: senza groupId Maven il purl resta vuoto. La tabella `plugins/catalog/java/groups.go` è un ripiego curato (regole più specifiche prima, `MinMajor` per i progetti che hanno cambiato groupId); con `central_lookup` (spento per default: usa la rete) gli archivi senza metadati si cercano per SHA-1 (`central.go`), scartando le risposte ambigue. `relocated.go` riconosce le librerie copiate sotto un altro package: la versione si scrive solo se è certa.
  - Ecosistemi: il valore è il tipo del purl. Uno nuovo richiede il cataloger, il confronto in `internal/versions`, la riga in `vulndb.Ecosystems` con un record vero in `vulntest/osv`, il default di `vulndb.ecosystems` e le librerie in `kb`. Gli avvisi di `swift` hanno come nome l'indirizzo del repository (`github.com/owner/repo`), senza distinguere le maiuscole. `conan` e `vcpkg` si confrontano con il NVD (`vulndb/products.go`) solo per i nomi di `products.yaml`; un pacchetto fuori elenco lascia l'ecosistema in `Unchecked` e viene nominato, mai in silenzio.
  - Un manifest (`package.json`, `Gemfile`…) si legge solo se manca il suo lock file: `internal/locks` lo decide e scrive l'avviso `no lock file`. La versione si riporta solo se è esatta.
  - `java`: `pom.go` applica parent e BOM dello stesso repository; `transitive.go` (`resolve_transitive`, spento per default: usa la rete) aggiunge le dipendenze delle dipendenze.
  - Ciò che è solo nelle directory di test (`srclang.Test`) riceve dal motore `chark:test` e scope `excluded` (`markTests`, `scan.mark_tests`), tranne nei file di un sistema.
  - `npm` ricava le dipendenze di sviluppo di Yarn e pnpm percorrendo il grafo (`markDev`): se manca un pezzo non ne marca nessuna. I crate trovati nei messaggi dei binari Rust hanno confidenza bassa (`IDPackage`), perché l'elenco non è completo.
- **Pacchetti delle distribuzioni** (`plugins/catalog/ospkg`, `internal/rpmdb`): `Partial.Files` dice quali file ha installato un pacchetto. Il motore ne ricava `installedBy`, e i componenti che lo hanno non si confrontano con le vulnerabilità, perché la distribuzione corregge senza cambiare versione; toglie anche certificati e chiavi pubbliche dei pacchetti (`dropTrusted`). In `vulndb/distro.go` le chiavi dei record hanno la release (`12/openssl`) e un record vuoto `12/` dice che è coperta: una release senza quel record è `Unchecked`. Un avviso con più CVE diventa una vulnerabilità per ciascuna, senza la severità dell'avviso.
- **Reporter**: CycloneDX tramite `cyclonedx-go` (default 1.7, `spec_version` configurabile); SPDX 2.3 scritto a mano. Le licenze diventano ID SPDX solo se note (`internal/license`), altrimenti nome libero in CycloneDX e `NOASSERTION` in SPDX, per non produrre documenti non validi. I test validano l'output sugli schemi ufficiali in `testdata`.
- **Vulnerabilità** (`internal/vulndb`, M2): `engine.Options.Match` le cerca tra visita e analyzer. `osv.go` legge gli avvisi, `match.go` li confronta e li unisce, `update.go` scarica le fonti; `vulntest` è una copia di prova. Le versioni si confrontano solo in `internal/versions`: una non valida è un errore, mai un'ipotesi. Ciò che non è stato controllato va dichiarato (`VulnDB.Unchecked`, `UncheckedComponents`, `NoneChecked`) e fa fallire `--fail-on` con 2, salvo `--allow-unchecked`. Se cambia il formato di `Advisory` la migrazione deve svuotare `vuln_feeds`, altrimenti l'ETag impedisce di ricaricare.
  - `vuln_records` tiene le versioni: `ReplaceRecords` scrive solo ciò che cambia, `DB.AsOf` legge a una data. EPSS è a parte (`ReplaceScores`), senza storia. NVD ed EUVD (`enrich.go`) completano, non sostituiscono: la fonte resta scritta in `SeveritySource` e `CVSS.Source`.
  - Nei feed `nvd-<anno>` ci sono anche i record `product:<nome>` (versioni colpite, oppure `Pending` se il NVD non le dice: solo un avviso, mai un'ipotesi) e `products`, l'elenco usato al caricamento: se una voce di `products.yaml` cambia, il feed si riscarica ignorando l'ETag. Se cambia ciò che si estrae dal NVD, aumentare `productsFormat`. I nomi nuovi vanno verificati sui file veri del NVD.
  - `community.go` legge FriendsOfPHP e ruby-advisory-db, che completano OSV per `composer` e `gem`: un loro avviso con lo stesso CVE si unisce agli altri. Un limite di versione malformato si ripara solo se il significato è certo (`repair` in `osv.go`), altrimenti l'avviso viene nominato.
  - `snapshot.go` e `signature.go`: la firma copre l'intero file e si verifica su una copia, prima di caricare. Entrambe le firme sono obbligatorie.
- **VEX e reachability** (M5): `internal/gobin` legge le funzioni di un binario Go, `plugins/analyze/goreach` le confronta con `Advisory.Imports`, `internal/vex` legge, applica e genera OpenVEX. I documenti si applicano a fine scansione, quindi cambiarli non cambia le scansioni già fatte. L'evidenza nel binario prevale su una dichiarazione. Ciò che è `Dismissed` resta nei report ma non conta nei gate.
- **Policy** (M5): `internal/policy` valuta il Rego degli utenti senza rete, con un limite di tempo e di valutazioni contemporanee. Una funzione nuova di OPA che esce dalla scansione va tolta in `capabilities`. Un errore, o nessuna policy, non è mai un'approvazione. `ProjectID` vuoto = policy del server, che vale per tutti i progetti. Un'eccezione vale per policy, livello (server o progetto) e messaggio identico, e ha sempre una scadenza; ciò che non è elencato (`Violation.Rest`) non si può accettare. Quelle sulle policy del server richiedono `GlobalPoliciesWrite`.
- **Plugin esterni** (M5): `pkg/plugin/external` ha il protocollo (`pluginpb/plugin.proto`, `make proto`) e i due lati, `internal/extplugin` avvia il processo. Un tipo o un metodo nuovo in `pkg/plugin` va aggiunto anche lì; un cambio incompatibile incrementa `ProtocolVersion`. `TestSameAsCompiled` confronta ogni plugin con la sua versione remota. L'immagine non ha `/tmp`: i socket stanno in `data_dir/plugins`.
- **Crittografia** (M3): i detector stanno in `plugins/crypto`, gli asset in `pkg/model/crypto.go`.
  - `internal/kb` è l'unica fonte di nomi, primitive, livelli di sicurezza e OID: un detector chiede a `kb` e non costruisce algoritmi a mano. Le versioni in `libraries.yaml` vanno verificate sulle note di rilascio, o confrontando i pacchetti pubblicati. Ogni libreria nominata dalle regole del sorgente ha lì la sua voce con `imports` (lo impone un test); ciò che non ha algoritmi propri va in `others` con il motivo, mai per zittire l'avviso su un pacchetto che non si è guardato. Livello quantistico 0 = vulnerabile, assente = sconosciuto: non confonderli.
  - `uses` richiede un'evidenza (`Evidence` con location) ed è aggiunta dal motore (`linkCrypto`); `provides` indica solo che il codice c'è. Un algoritmo che il codice non dichiara diventa "chosen at run time", mai un'ipotesi.
  - Il valore di una chiave o una password non finisce mai in asset, warning o log. I file sono ostili: parser propri con limiti (`internal/keystore`, `material/parse.go`), non `crypto/x509`.
  - `sourcecode` legge le parole del codice sorgente, non la sintassi: import e costanti dello stesso file. Le regole per linguaggio sono in `rules.yaml` (i test ne verificano ogni nome); una libreria nuova si aggiunge lì, con una riga in `sourcecode_test.go` (`want:` a fine riga). Quelle di Java e di Go stanno invece in `internal/kb/java.yaml` e `go.yaml`, perché servono anche a `javabytecode` e `gosymbols`: ogni nome va verificato sul jar o sul modulo pubblicato, e un test va in `jvmgo_test.go`. Swift usa anche le regole di C (`ofC`), Objective-C è C; in Dart un import senza prefisso dà al pacchetto ogni nome del file, quindi una regola non può coprire un pacchetto intero. `scope.go` trova le funzioni e le coppie di parentesi (una volta sola): il valore di un nome si cerca nella funzione della chiamata e in quelle che la contengono.
  - `sourcecode/across.go` segue un nome in un altro file, solo dove gli import dicono quale (mai per nome uguale): costanti con un solo valore e funzioni che passano un parametro a una libreria. Ogni file si legge una volta per scansione e se ne tiene il riassunto (`summary`), senza token; mentre si riassume un file non se ne leggono altri, quindi niente cicli né attese reciproche. Un linguaggio nuovo si aggiunge in `target` e `foreignName`. Due file possibili per lo stesso nome = nessuno.
  - `javabytecode/interpreter.go` segue le costanti in una sola classe. Le classi di test sono compilate in `testdata` insieme ai sorgenti.
  - `cyclonedx-go` 0.12 nella conversione di versione (`EncodeVersion`) trasforma gli asset in `application` e perde gli zeri: per 1.6 e 1.7 si usa `Encode`, con `downgrade` per la 1.6. Lo schema accetta anche il risultato sbagliato, quindi i test controllano pure i valori.
- **PQC** (M4): `internal/pqc` valuta gli asset con i profili (`profiles/*.yaml`, prima regola che corrisponde), `plugins/analyze/pqc` è analyzer e formato `pqc`, `plugins/report/html` riusa `Groups` e `Summary`.
  - Le date dei profili vengono solo dai documenti originali: a ogni modifica aggiornare `edition` e `checked` e la tabella scritta a mano in `TestBuiltinProfiles`. Se il documento non è leggibile va detto nel file. Le date CNSA 2.0 per categoria (fino al 2033) sono superate.
  - La valutazione è relativa al giorno della scansione, quindi è deterministica. `jobs.Report` la rifà con `?profile=` e per le scansioni precedenti a M4.
  - Un profilo che non tratta un algoritmo non dà alcun verdetto; "sconosciuto" non va mai presentato come sicuro. Ciò che è solo collegato in un binario (`EvidenceLinked`) resta separato.
- I report su file sono scritti dal client su un nome temporaneo e poi rinominati (`writeFile`); al massimo un formato va su stdout.

## Client (S4)

- `internal/cli`: `commands.go` è l'elenco dei comandi; `scan.go` scansioni e report, `admin.go` amministrazione, `session.go` credenziali. Un comando nuovo va provato in `cli_test.go`, che usa un server reale.
- `internal/client`: client HTTP. Non segue redirect e rifiuta `http` verso host non loopback. `CHARK_API_KEY` non va mai inviata a un server indicato solo da `./chark.yml` (`connect`).
- Il testo che arriva dal server passa da `printable` prima del terminale.

## Server (S1, S2, S3)

- `internal/authz`: ruoli, permessi e `Can`. Un permesso nuovo va aggiunto alla matrice di `authz_test.go`, che elenca i risultati attesi per esteso.
- `internal/oidc`: provider OIDC, usato solo da `authn`; il client ne riceve i dati da `GET /auth/oidc` e non importa la libreria. `oidctest` è il provider dei test.
- `internal/ldap`: directory LDAP, usata solo da `authn` (`ldaptest` è quella dei test). `users.login` dice come accede un utente. L'identità è issuer più subject (o ID dell'entry), mai il nome: `Store.IdentityUser` non deve poter assegnare un utente che ha una password.
- Gruppi: `oidc:NOME` e `ldap:NOME`, letti all'accesso e, per LDAP, riletti ogni 15 minuti (`RefreshLDAP`). I ruoli che ne derivano stanno in `Principal.ByGroup` e nei progetti con il ruolo più alto: un permesso si chiede sempre a `authz.Can`, mai a `GlobalRole`.
- `internal/authn`: password argon2id, sessioni, API key, limite dei tentativi. `CreateKey` e `RotateKey` ricevono lo `Store`, così la chiave e il suo evento di audit stanno nella stessa `Store.Tx`.
- `internal/store`: interfaccia e tipi; `store/postgres` la implementa. Le migrazioni sono `migrations/NNNN_nome.sql`, numerate senza salti: **non modificare una migrazione già applicata**, aggiungerne una nuova.
- `internal/store/pgtest`: `pgtest.Store(t)` dà a ogni test uno schema proprio su PostgreSQL reale. Avviare il database con `make db-up` (docker se accessibile, altrimenti podman).

- `internal/server`: `routes.go` è la tabella delle rotte con l'accesso richiesto; `server.go` autorizza prima di chiamare l'handler. Una rotta nuova va aggiunta anche a `matrix_test.go`. Le modifiche passano da `Server.change`, che salva l'audit nella stessa transazione. L'OpenAPI è generata da rotte e tipi di `pkg/api`.
- `internal/server/scans.go`: rotte di scansioni, report e credenziali git. L'upload è letto in streaming e sposta in avanti le scadenze della connessione.
- `internal/server/targets.go`: un progetto contiene più target (repository o artefatti) e ogni scansione appartiene a uno. `assign` lo trova o lo aggiunge. "Target" qui non è `engine.Options.Target`, che è il percorso da aprire.
- `internal/jobs`: coda e worker. Una scansione appartiene al worker solo finché ne rinnova il lease; ogni aggiornamento passa dal lease, mai dall'ID. File: `data_dir/uploads` (in attesa) e `data_dir/work/<lease>` (in corso).
- `internal/jobs/task.go` è la parte di una scansione che legge dati ostili (clone, immagine, estrazione, motore); `isolate.go` la fa fare a un processo separato (`chark-server scan-worker`, comando nascosto) con messaggi JSON su stdin e stdout. Il processo non riceve database, ambiente né chiave dei segreti: chiede le vulnerabilità al server. Ciò che manda non è fidato (`maxMessage`). Un dato nuovo per una scansione va aggiunto a `task`. I test lanciano il proprio binario: vedi `TestMain`.
- La coda è a turni tra progetti (`ClaimScan`), con quote in `store.Quota`.
- `internal/jobs/recheck.go`: ricontrollo dell'ultimo risultato di ogni target quando cambiano i dati. Un risultato non si modifica mai: un esito diverso è una scansione nuova (`recheck_of`). "Ultimo" si ordina per `coalesce(recheck_seq, seq)`, cioè per quando il contenuto è stato letto: usare `newest` in `store/postgres`, mai `seq` da solo. La versione dei dati (`VulnVersion`, numero di caricamenti) va letta prima dei dati. Ciò che richiede l'artefatto (funzioni Go) si conserva dal risultato vecchio o si dichiara non verificato (`keepFindings`).
- Ricerca tra progetti: `internal/jobs/index.go` copia l'ultimo risultato di ogni target nelle tabelle `index_*`, un ciclo solo che copre scansioni nuove, eliminate e risultati vecchi. Se cambia ciò che si estrae, aumentare `IndexFormat`: i risultati vengono riletti. Dove si può cercare lo dice `authz.Projects`; `Coverage` dichiara ciò che la ricerca non vede e anche i conteggi rispettano i permessi. Testi dell'artefatto nelle chiavi solo passando da `clean`.
- `internal/webhook` scrive, firma (Standard Webhooks) e invia i messaggi; `internal/jobs/notify.go` decide cosa dire e riprova. Le consegne si salvano nella stessa transazione della scansione di cui parlano (`ScanOutcome.Deliveries`, `AddDelivery`). Il confronto è `diff.News` con `PreviousScan`: vale sia per i ricontrolli sia per le scansioni, perché la prima delle due che vede i dati nuovi è l'unica che può avvisare. L'URL di un webhook è un segreto: cifrato, mai in risposte, log, errori o audit.
- `internal/egress`: unico modo di connettersi a un indirizzo scelto dagli utenti (cloni, immagini e webhook). Controlla host e indirizzo al momento della connessione: non aggirarlo (niente proxy, niente client HTTP propri).
- `internal/gitfetch`: scarica un commit e scrive solo directory e file regolari. `gittest` è un server git di prova.
- `internal/loadtest`, `cmd/chark-load`: prove di carico, non distribuite con le release. Le cifre pubblicate sono in `operazioni/esercizio`: rimisurarle quando cambia molto il motore o il formato dei risultati.
- `internal/apicoverage`, `cmd/chark-apis`: copertura delle librerie crittografiche, non distribuite con le release. `libraries.yaml` dice da dove si estraggono i nomi pubblici e quali contano (`also`, `skip` con il motivo); `apis/` è generata (`make crypto-apis`). Il test fallisce se una libreria scende sotto `min`: chi aggiunge regole alza `min`, non lo abbassa mai per far passare il test e non usa `skip` per nascondere una lacuna. È un esempio per nome, non un uso reale: non misura precisione né richiamo.
- `internal/image`: immagini container, da un archivio (`Open`) o da un registro (`Fetcher`). `Extract` scrive il filesystem finale dal livello più alto al più basso, così ciò che è nascosto non viene mai scritto; poi il motore scansiona una directory e `Describe` corregge il componente root. Le variabili d'ambiente dell'immagine possono contenere segreti: non leggerle. `imagetest` è il registro dei test.
- `internal/unpack`: unico modo di scrivere file non fidati (tar, cloni). `internal/secrets`: AES-256-GCM legato a progetto e host.
- `internal/web`: pagine per il browser in `/ui/`, file statici senza dipendenze né passaggi di build. Il testo si inserisce solo con `h` di `dom.js` (mai HTML) e la CSP non va allentata. La sessione è nel cookie `__Host-chark-session`, accettato solo da richieste dello stesso sito (`request.credential`). I permessi li decide il server: le pagine nascondono soltanto. Una pagina nuova va provata in `TestWeb` (`internal/cli/web_test.go`), che usa Chrome vero: senza Chrome si salta in locale, non in CI. Se cambia l'aspetto, `make screenshots` rifà le immagini della documentazione: riguardarle prima del commit.
- `internal/servercli`: comandi di `chark-server`; configurazione in `internal/config/server.go`.

## Vincoli del server

Dettagli in `docs/content/operazioni/sicurezza.it.md`. In sintesi:

- Autorizzazione negata di default, decisa solo in `authz.Can`; ogni rotta dichiara il permesso ed è nella matrice di test.
- Persistenza su PostgreSQL (`pgx`), testata su un database reale, mai saltando i test se manca.
- Segreti (API key, sessioni, password) salvati solo come hash; i token git e i webhook, che vanno riutilizzati, cifrati. Mai scritti in log, errori o audit.
- L'API non accetta percorsi del server. Gli unici indirizzi ammessi sono `https`, di un repository git, di un registro di immagini e di un webhook, raggiunti con le protezioni anti SSRF di `egress`; la configurazione dei plugin sta solo nel file del server.
- Il client non importa motore, `internal/app` né `plugins/`.

## Test

- **Ogni funzionalità ha i suoi test, scritti nello stesso task**, casi di errore inclusi.
- **Un task è concluso solo quando tutta la suite è verde**: eseguire `make check` (lint, test, race e soglia di copertura dell'80% per package, `scripts/cover.sh`) e riportare l'esito. Non saltare né indebolire un test per farlo passare.
- Ogni plugin nuovo ha test con `plugintest`; ogni formato nuovo ha un test di validazione sullo schema ufficiale.

## Esercizio (S5)

- `internal/metrics`: le etichette non devono contenere valori scelti dai chiamanti (percorsi, metodi, nomi). `/metrics` sta solo su `metrics_listen`, mai sull'API.
- Conservazione: `retentionDays` del progetto, applicata da `jobs.expire` (`DeleteOldScans`).
- Se cambiano `Dockerfile`, `deploy/` o la configurazione predefinita eseguire anche `make image-test` (richiede docker) e `make helm-test`. `appVersion` del chart segue l'ultima versione di `CHANGELOG.md`.

## CI e release

- `.github/workflows/ci.yml` esegue `make lint lint-ci test race cover image-test helm-test release-test vuln`, un job per target. Un controllo nuovo si aggiunge come target di `make` e alla matrice, così gira anche in locale.
- `release.yml` parte da un tag `v*`: `scripts/release.sh` (archivi riproducibili), `scripts/release-sbom.sh` (SBOM scritto da chark), immagine su ghcr.io, attestazioni Sigstore, bozza di release. La sezione di `CHANGELOG.md` è obbligatoria (`scripts/notes.sh`). Se cambiano gli script eseguire `make release-test`.
- Action e immagini di base sono fissate per digest; le aggiorna Dependabot.
- Ogni modifica che l'utente nota va in "Unreleased" di `CHANGELOG.md`.
- Identità Java (`plugins/catalog/java/groups.go`): solo coordinate verificate su Maven Central; una regola senza `*` prevale sul manifest. Un'identità sbagliata è peggio di una mancante. Le misure sono in `docs/content/concetti/accuratezza*.md`: vanno rifatte su artefatti non usati per le correzioni. Per la crittografia i progetti si scelgono con una regola fissata prima, il riferimento si scrive prima di eseguire gli strumenti e la pagina riporta la misura precedente alle correzioni, con la data, i commit e ciò che è stato corretto nel riferimento.
