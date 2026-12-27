# chark: architettura proposta

chark è un server API in Go, interrogato da una CLI, che scansiona una codebase o un artefatto (jar, war, ear, wheel, binario Go, ELF/PE, immagine OCI, SBOM esistente) e produce **SBOM, CBOM, vulnerabilità, VEX e readiness post-quantum** da un unico modello dati.

Il motore descritto qui gira nel server. API, progetti, credenziali, ruoli e CLI sono specificati in [server.md](server.md), che prevale in caso di differenze.

L'architettura riprende quella di [manent](https://github.com/manent-deployer/manent):

| manent | chark |
|---|---|
| `pkg/plugin` è l'unico package pubblico: contratto `Deployer`, interfacce opzionali, `Registry` di `Factory` | `pkg/plugin` con un contratto per *tipo* di plugin, interfacce opzionali, stesso `Registry` |
| `internal/app` è l'unico punto di composizione (`app.NewPlugins`) | identico: `app.NewPlugins` registra i plugin built-in |
| Plugin esterni come processi separati su gRPC (`hashicorp/go-plugin`), sha256 del binario verificato, env non ereditato | identico: `pkg/plugin/external` + `internal/extplugin`, `chark-plugin-*` |
| `plugins.<nome>` in `manent.yml`, chiave `external` per i plugin esterni | `plugins.<nome>` in `chark-server.yml` |
| CLI con `jessevdk/go-flags`, YAML in ingresso | identico |
| Errori permanenti contro transitori (`plugin.Permanent`) | identico, per le fonti di vulnerabilità (rete) |
| Dry-run sicuro di default | `--offline` sicuro di default per i plugin che non lo dichiarano |

## 1. Flusso

```mermaid
flowchart LR
    CLI["chark (CLI)"] -->|"upload o URL git via API"| T["target<br/>dir · git · jar/ear · image · sbom"]
    T --> S["Source<br/>apre un Tree"]
    S --> W["Walker<br/>una sola visita,<br/>archivi annidati"]
    W --> C["Catalogers<br/>componenti"]
    W --> D["Crypto detectors<br/>crypto asset"]
    C --> G[("Scan graph")]
    D --> G
    DB[("vulndb locale<br/>snapshot firmato")] --> M["Matcher"]
    G --> M --> G
    G --> A["Analyzers<br/>pqc · reachability · correlazione"]
    A --> G
    G --> P["Policy gate"]
    G --> R["Reporters<br/>CycloneDX · SPDX · CBOM · VEX · SARIF · HTML"]
    F["Feeds<br/>OSV · EUVD · NVD · KEV · EPSS"] -.->|chark-server vulndb update| DB
```

1. La **Source** riconosce il target e lo espone come `Tree` (filesystem virtuale in sola lettura).
2. Il **Walker** visita il `Tree` una sola volta e passa ogni file ai cataloger e ai detector che lo dichiarano (`Match`), in parallelo. Un archivio annidato (jar in war in ear, jar in fat-jar, layer di un'immagine) viene riaperto come sotto-`Tree`, con profondità e dimensione massime per difendersi dalle zip bomb.
3. **Catalogers** e **Detectors** scrivono nel grafo componenti, crypto asset e relazioni.
4. Il **Matcher** confronta i componenti (per purl ed ecosistema) con il database locale. Il confronto non va mai in rete: l'aggiornamento è un comando separato.
5. Gli **Analyzer** arricchiscono il grafo in ordine topologico (dichiarano cosa richiedono e cosa forniscono).
6. Il **Policy gate** decide il codice di uscita, i **Reporter** scrivono gli output.

## 2. Tipi di plugin (`pkg/plugin`)

Ogni plugin ha `Name()` ed è creato da una `Factory(cfg map[string]any, logger *slog.Logger)`, come in manent.

```go
// Source apre un target come albero di file.
type Source interface {
    Name() string
    Detect(target string) (confidence int, ok bool)
    Open(ctx context.Context, target string) (tree Tree, name string, err error)
}

// Cataloger trova componenti software (pacchetti, librerie, moduli).
type Cataloger interface {
    Name() string
    Match(f FileInfo) bool                     // percorso, nome, magic bytes
    Catalog(ctx context.Context, in Input) (*model.Partial, error)
}

// CryptoDetector trova crypto asset: algoritmi, chiavi, certificati, protocolli.
type CryptoDetector interface {
    Name() string
    Match(f FileInfo) bool
    Detect(ctx context.Context, in Input) (*model.Partial, error)
}

// Feed popola il database delle vulnerabilità (solo in `chark-server vulndb update`).
type Feed interface {
    Name() string
    Update(ctx context.Context, w vulndb.Writer, since time.Time) error
}

// Analyzer lavora sul grafo completo.
type Analyzer interface {
    Name() string
    Requires() []string                        // capacità richieste, es. "vulnerabilities"
    Provides() []string                        // es. "reachability", "pqc"
    Analyze(ctx context.Context, s *model.Scan) error
}

// Reporter serializza il grafo in un formato.
type Reporter interface {
    Name() string
    Formats() []string                         // es. "cyclonedx-json", "cyclonedx-xml"
    Write(ctx context.Context, s *model.Scan, format string, w io.Writer) error
}
```

Interfacce opzionali, sul modello di `DryRunner` di manent:

- `Offliner`: il plugin dichiara di non usare la rete. Con `--offline` i plugin che non lo implementano vengono saltati.
- `VersionScheme`: un plugin fornisce il confronto di versioni per un ecosistema (maven, pep440, semver, deb, rpm, apk).
- `Configurable`: `Validate(cfg)` per `chark-server config validate`.
- `io.Closer`: risorse da rilasciare (processi dei plugin esterni).

`plugin.Permanent(err)` distingue gli errori che un retry non risolve, utile ai `Feed`.

### Plugin esterni

Come in manent: `external.Serve(myplugin.Factory)` in un `main`, configurato con

```yaml
plugins:
  acme-detector:
    external:
      command: /opt/chark/plugins/chark-plugin-acme
      sha256: 3b1f...
```

Un servizio gRPC per tipo di plugin; i plugin esterni leggono i file tramite un servizio `Files` esposto dall'host con il `GRPCBroker`, quindi l'artefatto non viene copiato. Il grafo viaggia nel formato `chark-json`, così il protocollo non cambia con il modello. Il processo dura quanto una scansione; non riceve l'ambiente, ma ha i permessi del server: non è isolato. `ProtocolVersion` va incrementato a ogni cambio incompatibile del proto.

## 3. Modello dati (`pkg/model`)

Un grafo con ID stabili (diventano i `bom-ref` di CycloneDX):

- `Component`: purl, CPE, nome, versione, ecosistema, licenze, hash, percorso nell'artefatto (anche annidato: `app.ear!/lib/x.war!/WEB-INF/lib/y.jar`), metodo di identificazione (`metadata`, `filename`, `fingerprint`) e confidenza.
- `CryptoAsset`: tipo CycloneDX (`algorithm`, `certificate`, `related-crypto-material`, `protocol`), primitiva, famiglia, parametri (dimensione della chiave, curva, modalità, padding), OID, livello di sicurezza classico e quantistico, *evidenza* (file, offset o classe e metodo, snippet).
- `Vulnerability`: ID e alias (CVE, GHSA, EUVD, OSV), intervalli affetti, versioni corrette, CVSS, EPSS, KEV, CWE, fonte e data dello snapshot.
- `Relationship`: `contains`, `dependsOn`, `provides` (libreria → algoritmo), `uses` (componente → algoritmo), `affects` (vulnerabilità → componente).
- `Finding`: risultato di un analyzer o di una policy (PQC, reachability, certificato scaduto), con severità e rimedio.
- `Metadata`: target, digest, versione di chark, plugin usati con le versioni, snapshot del DB, profilo di policy, data "as-of".

Il formato nativo (`chark-json`) serializza il grafo completo: il server lo conserva per ogni scansione, e `chark report` e `chark diff` lavorano su di esso senza riscansionare.

## 4. Knowledge base crittografica (`internal/kb`)

Dati, non codice, embedded nel binario e aggiornabili con `chark-server vulndb update`:

- **algorithms.yaml**: nome canonico, alias (`RSA/ECB/PKCS1Padding`, `sha256WithRSAEncryption`, `EVP_PKEY_RSA`), OID, primitiva, famiglia CycloneDX, sicurezza classica e quantistica.
- **libraries.yaml**: librerie crittografiche per ecosistema e purl, con *capacità per intervallo di versioni* (es. `pkg:maven/org.bouncycastle/bcprov-jdk18on@>=1.79 → ml-kem, ml-dsa, slh-dsa`). Da qui nasce il suggerimento "aggiorna a X per abilitare la PQC".
- **profili PQC** (in `internal/pqc/profiles`): `nist-ir8547`, `cnsa2`, `eu-pqc-roadmap`, `eu-pqc-high-risk`, `bsi-tr-02102`. Regole del tipo "algoritmo + uso + parametri → stato e data". Le categorie CNSA non servono più: la FAQ 2.1 le ha sostituite con date comuni.

## 5. Database delle vulnerabilità (`internal/vulndb`)

- PostgreSQL, lo stesso del server, in tabelle con prefisso `vuln_` che si possono svuotare e ricaricare senza toccare i dati applicativi.
- Fonti: OSV per ecosistema (GHSA, Go vulndb, PyPA), CISA KEV, EPSS, NVD (un feed per anno), EUVD (corrispondenza tra CVE e identificativi europei). NVD ed EUVD completano ciò che gli avvisi non dicono: non decidono se un componente è affetto. Il download usa l'ETag e avviene solo in un aggiornamento: **le scansioni non usano la rete**. Ogni fonte è sostituita in una transazione: se una fallisce restano i suoi dati precedenti e le altre proseguono.
- Confronto (`Matcher`) per purl e versione esatta, con le regole di ogni ecosistema (`internal/versions`: Maven, PEP 440, SemVer). Gli avvisi collegati da un alias diventano una sola vulnerabilità, con il CVE come ID; la gravità è la più alta tra quelle dichiarate, altrimenti quella del CVSS più recente, altrimenti `unknown`.
- Ciò che non è stato confrontato è sempre dichiarato (`metadata.vulnDB.unchecked`, warning): un database vuoto non deve sembrare un'assenza di vulnerabilità.
- Il confronto è per modulo. Nei binari Go `go-reachability` cerca le funzioni vulnerabili: se non ci sono il componente è `not_affected`; se ci sono potrebbero essere chiamate, ma le chiamate non vengono seguite.
- Il report dice *chi* afferma cosa: `affects[].advisories`.
- **Snapshot portabili** in JSON Lines compresso, indipendenti dal database (`chark-server vulndb export` / `import`), firmati con una **firma ibrida Ed25519 + ML-DSA-65** (`crypto/mldsa` della standard library); devono essere valide entrambe: uno strumento per la PQC non firma i propri dati con un solo algoritmo vulnerabile al quantum.
- `vuln_records` conserva le *versioni* dei record (`from_at`, `to_at`) e `vuln_loads` i caricamenti, per la scansione `--as-of <data>`: ciò che *questo server* sapeva quel giorno. EPSS non ha storia, perché ogni punteggio cambia ogni giorno.

## 6. CLI e server (`cmd/chark`, `cmd/chark-server`)

Comandi, configurazione e autenticazione sono in [server.md](server.md), sezioni 7 e 8. Le fasi successive aggiungono al client, sempre tramite API:

```
chark cbom    <target>          solo crypto asset e PQC
chark vuln    <target|sbom>     vulnerabilità, anche da una SBOM esistente
chark pqc     <target>          readiness e piano di migrazione   --profile nist-ir8547,cnsa2
chark diff    <scan-id> <scan-id>  componenti, CVE, regressioni crypto
chark vex     list|show|set|remove       la bozza è il formato openvex-json
chark policy  list|show|set|remove|check --file per provarne una
```

con le opzioni `--profile`, `--policy`, `--fail-on SEV` e `--as-of DATE`. La scansione non usa la rete, salvo il clone di un repository git e i plugin che il server abilita esplicitamente.

Codici di uscita: `0` ok, `1` violazione di policy o `--fail-on`, `2` errore di esecuzione.

## 7. Struttura del repository

```
cmd/
  chark/                       main della CLI (client)
  chark-server/                main del server
  chark-plugin-example/        plugin esterno di esempio
pkg/
  plugin/                      contratti pubblici, Registry, Tree, FileInfo, Permanent
  plugin/external/             gRPC (proto, Serve, client)
  model/                       grafo della scansione
  api/                         tipi dell'API
internal/
  server/ authn/ authz/        API, autenticazione, ruoli (vedi server.md)
  store/ jobs/                 persistenza, coda delle scansioni
  gitfetch/ secrets/           clone git, cifratura delle credenziali
  client/ servercli/           client HTTP, comandi del server
  app/                         composizione: NewPlugins, NewEngine
  cli/                         comandi go-flags del client
  config/                      chark-server.yml e chark.yml, validazione
  engine/                      walker, dispatch, matcher, ordinamento degli analyzer
  vulndb/                      schema PostgreSQL, snapshot, firma
  kb/                          knowledge base crypto (embedded)
  extplugin/                   avvio e gestione dei plugin esterni
  policy/                      gate (Rego)
  version/
plugins/
  source/{dir,archive,oci,sbom}
  catalog/{maven,gomod,gobinary,python,npm,nuget,...}
  crypto/{knownlibs,javabytecode,gosymbols,native,constants,cryptoconfig,material}
  feed/{osv,euvd,nvd,kev,epss}
  analyze/{pqc,reachability-go,reachability-java,cryptovuln,shaded}
  report/{native,table,cyclonedx,spdx,openvex,csaf,sarif,html}
docs/
```

## 8. Librerie

| Uso | Libreria |
|---|---|
| CLI | `github.com/jessevdk/go-flags` (come manent) |
| Plugin esterni | `github.com/hashicorp/go-plugin`, `google.golang.org/grpc` |
| CycloneDX 1.7 | `github.com/CycloneDX/cyclonedx-go` |
| SPDX | `github.com/spdx/tools-golang` |
| VEX | `github.com/openvex/go-vex` |
| purl | `github.com/package-url/packageurl-go` |
| SARIF | scritto a mano, validato sullo schema ufficiale |
| CVSS | `github.com/pandatix/go-cvss` |
| DB (applicativo e vulnerabilità) | PostgreSQL con `github.com/jackc/pgx/v5` |
| Clone git | `github.com/go-git/go-git/v5` |
| API | `net/http` (standard library) |
| Password | `golang.org/x/crypto/argon2` |
| OIDC | `github.com/coreos/go-oidc/v3` e `golang.org/x/oauth2`, solo nel server |
| PQC per le firme | `crypto/mldsa` (standard library) |
| Policy | `github.com/open-policy-agent/opa` (come manent) |
| Immagini OCI | `github.com/google/go-containerregistry` |
| Bytecode Java | parser del class file scritto in casa (formato stabile, pochi KB di codice) |
| Binari Go | `debug/buildinfo`, `debug/elf`, `debug/pe`, `debug/macho`, `debug/gosym` (standard library) |

## 9. Roadmap

Stato al 27/12/2026: **tutte le fasi, M0–M5 e S0–S6, sono completate.** `chark-server` gestisce utenti, progetti, credenziali e audit, e scansiona upload e repository git; `chark` è il client. Un progetto contiene più repository e artefatti (target).

| Fase | Contenuto | Risultato verificabile |
|---|---|---|
| **M0 scheletro** ✅ | CLI, config, Registry, modello, engine, source `dir` e `archive`, reporter `native` e `table` | `chark scan ./x.jar` elenca i file visitati |
| **M1 SBOM** ✅ | Cataloger `java` (archivi annidati e shaded, pom.xml, gradle.lockfile), `go` (binari e go.mod), `python`, `npm`; CycloneDX 1.7 e SPDX 2.3 | Output validato sugli schemi ufficiali; EAR di prova con Jenkins 2.462.3: 293 componenti, 4 senza purl. Confronto con Syft ancora da fare |
| **S0 base di test** ✅ | `make check` con soglia di copertura; test per i package che non ne avevano (`app`, `license`, `version`, `model`, `plugin`, `native`, `table`, `dir`, `file`); `cli` ed `engine` sopra soglia | `make check` verde |
| **S1 dati e identità** ✅ | `store` PostgreSQL con migrazioni, container per i test, `authn`, `authz`, audit | Suite dello store e regole dei ruoli verdi |
| **S2 API di amministrazione** ✅ | `chark-server`, login, utenti, progetti, membri, API key, OpenAPI | Matrice di autorizzazione completa |
| **S3 API di scansione** ✅ | Upload, URL git (pubblici e privati), coda, worker, report, limiti | Scansione via HTTP con una API key, da upload e da URL git |
| **S4 CLI client** ✅ | Client HTTP, nuovi comandi, rimozione della scansione locale, README | Test end-to-end; `cmd/chark` non dipende dal motore |
| **S5 esercizio** ✅ | Conservazione, metriche, immagine container | `make image-test` |
| **M2 vulnerabilità** ✅ | Feed OSV, KEV, EPSS; vulndb; matcher maven, semver, go, pep440; SARIF; `--fail-on`; identificazione dei jar senza metadati per SHA-1 (indice Maven); rilevamento dei package rilocati (es. `io/grpc/netty/shaded/io/netty`) | CVE noti trovati su artefatti reali (log4j-core 2.14.1, spring-beans 5.3.17, netty rilocato in grpc-netty-shaded) |
| **M3 CBOM** ✅ | `knownlibs`, `javabytecode`, `gosymbols`, `material` (certificati, chiavi, keystore), `cryptoconfig`; CBOM CycloneDX 1.7 e 1.6, `chark cbom` | CBOM valida sugli schemi ufficiali CycloneDX 1.7 e 1.6 |
| **M4 PQC** ✅ | Profili `nist-ir8547`, `cnsa2`, `eu-pqc-roadmap`, `eu-pqc-high-risk`, `bsi-tr-02102` e profili del server; analyzer `pqc`, crypto-agility per dipendenza, `chark pqc`, report HTML. ANSSI rinviato: fonte originale non leggibile | Piano di migrazione con date per asset |
| **M5 avanzate** ✅ | Reachability Go e VEX, `diff`, plugin esterni gRPC, gate Rego, snapshot firmati, EUVD e NVD, `--as-of` | Tutti i plugin di chark danno la stessa scansione compilati ed esterni (`TestSameAsCompiled`); l'esempio `chark-plugin-composer` gira come processo |
| **S6 OIDC** ✅ | Accesso delle persone con un provider OIDC: codice con PKCE dal browser, scambio sul server, utenti riconosciuti per issuer e subject | Accesso con un provider di prova (`internal/oidc/oidctest`) e, a mano, con Dex |
