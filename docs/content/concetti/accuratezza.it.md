---
title: "Accuratezza della SBOM e del CBOM scritti da chark"
description: "Quante librerie di un'applicazione Java identifica chark e quanta crittografia trova in 19 progetti open source: cifre, errori e limiti."
---

# Accuratezza

Quanto bene chark trova ciò che c'è in un artefatto. Uno scanner dovrebbe mostrare i suoi numeri, compresi quelli che non sono buoni.

!!! note "Quando"
    Dicembre 2026, chark prima della sua prima versione, con le impostazioni predefinite e senza rete. La crittografia è stata rimisurata prima della versione 0.3.0.

## Applicazioni Java { #java }

Un jar non dice sempre quale libreria è: il `groupId` manca quando la build non è fatta con Maven. Un'identità sbagliata è peggio di una mancante, perché le sue vulnerabilità vengono cercate sotto un altro nome e nessuno se ne accorge.

La verifica non dipende da chark: un'identità è giusta se Maven Central ha, a quelle coordinate, un file con lo stesso SHA-1.

| Applicazioni | Librerie | Confermate | Sbagliate | Non verificabili | Non identificate |
|---|--:|--:|--:|--:|--:|
| Jenkins 2.479.1 e kafka-ui 0.7.2 | 290 | 232 | 0 | 46 | 12 |

- **Sbagliate**: Central conferma un'altra identità, data da un secondo generatore di SBOM.
- **Non verificabili**: Central non ne conferma nessuna. Quasi tutte sono pubblicate altrove, come le librerie di Jenkins e di Confluent. Almeno cinque sono errori: quattro `swagger-*-jakarta`, che perdono la fine del nome, e `jbcrypt`.
- **Non identificate**: chark dichiara di non conoscere il `groupId`, e che la libreria non è stata controllata per le vulnerabilità.

Queste due applicazioni sono state scelte dopo le correzioni riportate sotto, e non sono servite a farle. Sulle due precedenti, Spring Cloud Skipper 2.11.5 e Kafdrop 4.0.2, la prima misura dava 340 identità giuste su 400.

Se un'identità manca, [`groups`](../operazioni/configurazione.md) nel plugin `java` aggiunge quelle della tua azienda, e `central_lookup` le cerca per SHA-1.

## Lock file e binari { #locks }

Su 20 lock file e programmi di progetti noti (React, Jest, Vite, Vue, Mastodon, Rails, uv, Poetry, Prometheus e altri) l'elenco di chark è stato confrontato con quello di un secondo generatore. Coincidono, salvo scelte volute:

| Caso | chark |
|---|---|
| Dipendenze di sviluppo | Elencate, con lo scope `excluded` |
| I pacchetti del progetto stesso | Esclusi |
| Binari Rust senza `cargo-auditable` | I crate nominati nei messaggi: 19 in ripgrep |
| Wheel Python non installate | Lette |

## Crittografia { #cryptography }

Diciannove progetti open source, i cui sorgenti sono stati letti da chark il 30 dicembre 2026. Il riferimento è l'elenco delle famiglie di algoritmi (AES, RSA, SHA-2…) che il codice del progetto chiede, scritto leggendo i sorgenti, senza i test, prima delle scansioni. La tabella dice quante ne ha trovate chark.

| Progetto | Famiglie | chark |
|---|--:|--:|
| Java: cryptomator `ba97d53` | 4 | 4 |
| Java: Aegis `d5b5246` | 8 | 8 |
| Go: rclone `a57c379` | 15 | 13 |
| Go: kopia `3d1d8ae` | 11 | 11 |
| Python: algo `f713ef1` | 1 | 1 |
| Python: local-deep-research `a3daa71` | 5 | 5 |
| JavaScript: gun `6f6a9cd` | 7 | 7 |
| TypeScript: tutanota `da270cf` | 13 | 12 |
| C#: Masuit.Tools `4831a0e` | 8 | 8 |
| C#: jose-jwt `4ab9c46` | 9 | 9 |
| Kotlin: android-sms-gateway `91fa8a4` | 6 | 6 |
| PHP: TeamPass `b7a2a0c` | 9 | 9 |
| Ruby: backup `86c9b07` | 3 | 1 |
| Rust: ockam `0435d8d` | 6 | 6 |
| C: minizip-ng `e980911` | 5 | 4 |
| C++: securefs `09c0f38` | 9 | 9 |
| Swift: adamant-iOS `515742a` | 11 | 11 |
| Dart: syphon `05ef8d4` | 5 | 5 |
| Elixir: cloak `9a3d10c` | 1 | 1 |
| **Tutti** | **136** | **130** |

**Come sono stati scelti i progetti.** La regola è stata fissata prima delle scansioni: i progetti di GitHub con l'argomento `encryption` e più stelle, due per Java, Go, Python, JavaScript con TypeScript e C#, uno per gli altri. Esclusi: i progetti già usati per scrivere le regole, le librerie crittografiche, i repository oltre 300 MB e quelli che non chiamano librerie crittografiche. I progetti letti per la versione 0.2.0 non sono stati tutti annotati, quindi uno di questi potrebbe essere stato tra loro.

**La versione di chark** è quella precedente alle correzioni suggerite da questa misura. Con quelle trova 132 famiglie.

### Cosa manca a chark { #crypto-missed }

- **rclone**: Whirlpool, di una libreria che non era nota (ora lo è), e SRP, che il progetto implementa da sé.
- **tutanota**: bcrypt, una copia del codice in un file JavaScript.
- **backup**: AES e PBKDF2, che sono argomenti del comando `openssl`.
- **minizip-ng**: PBKDF2, che il progetto implementa da sé (ora viene trovato).
- **Un errore**: in jose-jwt ha scambiato per bcrypt una classe di nome `BCrypt`, che chiama l'API di Windows con quel nome. È corretto.

### Quanto fidarsi di queste cifre { #crypto-trust }

- Il riferimento è stato scritto dagli autori di chark. Dopo le scansioni tre voci sono state corrette rileggendo il codice: bcrypt in TeamPass, che è solo nei test, e ChaCha20 e BLAKE2 in ockam, dietro un'opzione che il progetto rifiuta di compilare, sono stati tolti; AES in adamant-iOS è stato aggiunto, perché l'aveva trovato chark. Sono tutte a favore di chark: con il primo riferimento ne ha 129 su 138.
- Le famiglie dubbie, come quelle presenti solo nella copia di una libreria o in un testo di aiuto, non contano.
- Una famiglia conta una volta per progetto, qualunque sia il numero di chiamate. La tabella non dice se modo, dimensione della chiave e riga sono giusti.
- In un progetto privato, con librerie usate da pochi, aspettati di meno.

La [prossima misura](https://github.com/joeg-ita/chark/tree/master/benchmark) è pronta per cominciare, con regole che tolgono queste debolezze: i progetti sono estratti a sorte, conta anche ciò che viene segnalato per errore, e il riferimento lo scrive chi non lavora a chark. Quella persona manca ancora: sei tu?

## Cosa hanno corretto le misure { #corrections }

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

- È un campione piccolo, scelto dagli autori di chark. I lock file di NuGet e Gradle non sono stati misurati.
- Non misura le vulnerabilità. Per la crittografia ci sono uno o due progetti per linguaggio.
- Le immagini container non sono in queste misure. Su quattro (Alpine, Debian, Python, UBI 9) chark ha trovato tutte le vulnerabilità che un secondo scanner trova nei pacchetti di Debian e Alpine con i dati della distribuzione; delle 464 di una vecchia UBI 9 non ha trovato le 132 [senza una correzione](../guida/vulnerabilita.md#distributions).
