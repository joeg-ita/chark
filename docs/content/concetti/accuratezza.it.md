---
title: "Accuratezza: chark a confronto con Syft, CBOMkit e cdxgen"
description: "Accuratezza della SBOM misurata contro Syft, e crittografia trovata in 19 progetti open source a confronto con CBOMkit e cdxgen, errori e limiti compresi."
---

# Accuratezza

Quanto bene chark trova ciò che c'è in un artefatto, misurato rispetto a [Syft](https://github.com/anchore/syft), il generatore di SBOM open source più usato. Uno scanner dovrebbe mostrare i suoi numeri, compresi quelli che non sono buoni.

!!! note "Quando"
    Dicembre 2026, chark prima della sua prima versione e Syft 1.58.0, entrambi con le impostazioni predefinite e senza rete. La crittografia è stata rimisurata prima della versione 0.3.0.

## Applicazioni Java { #java }

Un jar non dice sempre quale libreria è: il `groupId` manca quando la build non è fatta con Maven. Un'identità sbagliata è peggio di una mancante, perché le sue vulnerabilità vengono cercate sotto un altro nome e nessuno se ne accorge.

La verifica non dipende da nessuno dei due strumenti: un'identità è giusta se Maven Central ha, a quelle coordinate, un file con lo stesso SHA-1.

| Applicazione | Librerie | | Confermate | Sbagliate | Non verificabili | Non identificate |
|---|--:|---|--:|--:|--:|--:|
| Jenkins 2.479.1 e kafka-ui 0.7.2 | 290 | chark | 232 | 0 | 46 | 12 |
| | | Syft | 215 | 18 | 56 | 1 |

- **Sbagliate**: Central conferma l'altro strumento.
- **Non verificabili**: Central non conferma nessuno dei due. Quasi tutte sono pubblicate altrove, come le librerie di Jenkins e di Confluent. Per chark almeno cinque sono errori: quattro `swagger-*-jakarta`, che perdono la fine del nome, e `jbcrypt`.
- **Non identificate**: chark dichiara di non conoscere il `groupId`, e che la libreria non è stata controllata per le vulnerabilità.

Queste due applicazioni sono state scelte dopo le correzioni riportate sotto, e non sono servite a farle. Sulle due precedenti, Spring Cloud Skipper 2.11.5 e Kafdrop 4.0.2, la prima misura era alla pari: 340 giuste per chark e 342 per Syft, su 400.

Se un'identità manca, [`groups`](../operazioni/configurazione.md) nel plugin `java` aggiunge quelle della tua azienda, e `central_lookup` le cerca per SHA-1.

## Lock file e binari { #locks }

Su 20 lock file e programmi di progetti noti (React, Jest, Vite, Vue, Mastodon, Rails, uv, Poetry, Prometheus e altri) i due elenchi coincidono, salvo scelte volute:

| Caso | chark | Syft |
|---|---|---|
| Dipendenze di sviluppo | Elencate, con lo scope `excluded` | Escluse per npm, PHP e altri |
| I pacchetti del progetto stesso | Esclusi | Elencati |
| Binari Rust senza `cargo-auditable` | I crate nominati nei messaggi: 19 in ripgrep | Nessuno |
| Wheel Python non installate | Lette | Non lette in una directory |

## Crittografia { #cryptography }

Diciannove progetti open source, i cui sorgenti sono stati letti da ogni strumento il 30 dicembre 2026. Il riferimento è l'elenco delle famiglie di algoritmi (AES, RSA, SHA-2…) che il codice del progetto chiede, scritto leggendo i sorgenti, senza i test, prima di eseguire gli strumenti. La tabella dice quante ne ha trovate ognuno.

| Progetto | Famiglie | chark | CBOMkit | cdxgen |
|---|--:|--:|--:|--:|
| Java: cryptomator `ba97d53` | 4 | 4 | 1 | 1 |
| Java: Aegis `d5b5246` | 8 | 8 | 6 | 4 |
| Go: rclone `a57c379` | 15 | 13 | – | 2 |
| Go: kopia `3d1d8ae` | 11 | 11 | – | 8 |
| Python: algo `f713ef1` | 1 | 1 | 0 | 0 |
| Python: local-deep-research `a3daa71` | 5 | 5 | non terminato | 0 |
| JavaScript: gun `6f6a9cd` | 7 | 7 | – | 2 |
| TypeScript: tutanota `da270cf` | 13 | 12 | – | 3 |
| C#: Masuit.Tools `4831a0e` | 8 | 8 | 8 | 6 |
| C#: jose-jwt `4ab9c46` | 9 | 9 | 8 | 7 |
| Kotlin: android-sms-gateway `91fa8a4` | 6 | 6 | – | 0 |
| PHP: TeamPass `b7a2a0c` | 9 | 9 | – | 0 |
| Ruby: backup `86c9b07` | 3 | 1 | – | 1 |
| Rust: ockam `0435d8d` | 6 | 6 | – | 0 |
| C: minizip-ng `e980911` | 5 | 4 | – | 3 |
| C++: securefs `09c0f38` | 9 | 9 | – | 0 |
| Swift: adamant-iOS `515742a` | 11 | 11 | – | 1 |
| Dart: syphon `05ef8d4` | 5 | 5 | – | 0 |
| Elixir: cloak `9a3d10c` | 1 | 1 | – | 0 |
| **Tutti** | **136** | **130** | | **38** |
| **I cinque letti da CBOMkit** | **30** | **30** | **23** | **18** |

Il trattino indica un linguaggio che la versione di CBOMkit usata qui non legge.

**Come sono stati scelti i progetti.** La regola è stata fissata prima delle scansioni: i progetti di GitHub con l'argomento `encryption` e più stelle, due per i linguaggi letti anche dagli altri strumenti, uno per gli altri. Esclusi: i progetti già usati per scrivere le regole, le librerie crittografiche, i repository oltre 300 MB e quelli che non chiamano librerie crittografiche. I progetti letti per la versione 0.2.0 non sono stati tutti annotati, quindi uno di questi potrebbe essere stato tra loro.

**La versione di chark** è quella precedente alle correzioni suggerite da questo confronto. Con quelle trova 132 famiglie.

Che cosa legge ogni strumento e quale scegliere: [Strumenti CBOM a confronto](../howto/cbom-tools.md).

### Cosa manca a chark { #crypto-missed }

- **rclone**: Whirlpool, di una libreria che non era nota (ora lo è), e SRP, che il progetto implementa da sé.
- **tutanota**: bcrypt, una copia del codice in un file JavaScript.
- **backup**: AES e PBKDF2, che sono argomenti del comando `openssl`.
- **minizip-ng**: PBKDF2, che il progetto implementa da sé (ora viene trovato).
- **Un errore**: in jose-jwt ha scambiato per bcrypt una classe di nome `BCrypt`, che chiama l'API di Windows con quel nome. È corretto.

### Le condizioni degli altri { #crypto-others }

- **[CBOMkit](https://github.com/cbomkit/cbomkit)**: `cbomkit-action` 2.4.0, che ha il motore del plugin Sonar Cryptography, senza rete. I progetti Java non sono stati compilati, e a questo motore serve la build per conoscere i tipi: con quella può trovare di più. Su local-deep-research ha esaurito i 5 GB di memoria. Il suo motore per Go non è nell'action.
- **[cdxgen](https://github.com/cdxgen/cdxgen)**: l'immagine ufficiale 13.12.0, senza rete e con 4,5 GB di memoria. La cifra unisce i risultati di `cbom` e di `cdxgen --include-crypto`. I due progetti Go sono stati riletti con la rete, perché la sua analisi di Go ha bisogno delle dipendenze: le cifre sono quelle. Su rclone quell'analisi non è terminata. Su local-deep-research e TeamPass è stato fermato dopo 8 minuti. cdxgen tralascia di proposito gli algoritmi senza un OID noto, e la sua documentazione promette di leggere gli algoritmi nel codice solo per alcuni linguaggi.
- **Errori degli altri**: cdxgen segnala RC4 in due righe di Masuit.Tools che usano DES, e DSA in due righe dei test di jose-jwt che usano ML-DSA.

### Quanto fidarsi di queste cifre { #crypto-trust }

- Il riferimento è stato scritto dagli autori di chark. Dopo le scansioni tre voci sono state corrette rileggendo il codice: bcrypt in TeamPass, che è solo nei test, e ChaCha20 e BLAKE2 in ockam, dietro un'opzione che il progetto rifiuta di compilare, sono stati tolti; AES in adamant-iOS è stato aggiunto, perché l'aveva trovato chark. Sono tutte a favore di chark: con il primo riferimento ne ha 129 su 138.
- Le famiglie dubbie, come quelle presenti solo nella copia di una libreria o in un testo di aiuto, non contano per nessuno.
- Una famiglia conta una volta per progetto, qualunque sia il numero di chiamate. La tabella non dice se modo, dimensione della chiave e riga sono giusti.
- In un progetto privato, con librerie usate da pochi, aspettati di meno.

La [prossima misura](https://github.com/joeg-ita/chark/tree/master/benchmark) è pronta per cominciare, con regole che tolgono queste debolezze: i progetti sono estratti a sorte, conta anche ciò che uno strumento segnala per errore, e il riferimento lo scrive chi non lavora a nessuno degli strumenti. Quella persona manca ancora: sei tu?

## Cosa ha corretto il confronto { #corrections }

Questi difetti di chark sono emersi da questo lavoro, e ora ognuno ha un test:

- un `package-lock.json` di versione 2 o 3 non veniva letto se un pacchetto aveva dipendenze, cioè quasi sempre;
- i jar eseguibili di Spring Boot, che iniziano con uno script, venivano saltati;
- in `pnpm-lock.yaml` i nomi con un `_` erano sbagliati;
- un jar con una sola libreria all'interno poteva prenderne l'identità;
- i gruppi ricavati dal manifest erano sbagliati per librerie come `jna`, `caffeine` e `tomcat-embed-core`;
- una scansione non diceva, senza `-v`, che qualcosa non era stato letto;
- l'inventario della crittografia di un progetto Python, JavaScript o C# era vuoto, e nulla diceva che il codice non era stato analizzato: ora il codice viene letto;
- in Java le classi di Tink e i nomi composti a runtime, come `"PBKDF2With" + …`, non erano riconosciuti;
- in Java e Go erano riconosciute poche librerie oltre a quelle della piattaforma;
- una classe C# di nome `BCrypt` che chiama l'API di Windows era scambiata per l'hash delle password.

## Limiti

- È un campione piccolo, scelto dagli autori di chark. I lock file di NuGet e Gradle non sono stati confrontati.
- Non misura le vulnerabilità. Per la crittografia ci sono uno o due progetti per linguaggio.
- Le immagini container non sono in queste misure. Su quattro (Alpine, Debian, Python, UBI 9) chark ha trovato tutte le vulnerabilità che Grype trova nei pacchetti di Debian e Alpine con i dati della distribuzione; delle 464 di una vecchia UBI 9 non ha trovato le 132 [senza una correzione](../guida/vulnerabilita.md#distributions).
