# Accuratezza

Quanto bene chark trova ciò che c'è in un artefatto, misurato rispetto a [Syft](https://github.com/anchore/syft), il generatore di SBOM open source più usato. Uno scanner dovrebbe mostrare i suoi numeri, compresi quelli che non sono buoni.

!!! note "Quando"
    Dicembre 2026, chark prima della sua prima versione e Syft 1.58.0, entrambi con le impostazioni predefinite e senza rete.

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

Cinque progetti noti, uno per linguaggio, scelti perché usano molta crittografia. Il riferimento è l'elenco delle famiglie di algoritmi (AES, RSA, SHA-2…) che il codice del progetto chiede, scritto leggendo i sorgenti, senza i test. La tabella dice quante ne ha trovate ogni strumento.

| Progetto | Famiglie | chark | CBOMkit | cdxgen |
|---|--:|--:|--:|--:|
| Java: Nimbus JOSE+JWT 10.11.1 | 11 | 11 | 7 | 5 |
| Go: age 1.4.0 | 9 | 9 | 4 | 5 |
| Python: Paramiko `e930732` | 14 | 13 | 2 | 4 |
| JavaScript: ssh2 `0bd8191` | 20 | 20 | non supportato | 8 |
| C#: SSH.NET 2026.0.1 | 17 | 17 | 9 | 7 |

[CBOMkit](https://github.com/cbomkit/cbomkit) 3.0.0-beta.3 ha il motore del plugin Sonar Cryptography, qui compilato anche per Go. [cdxgen](https://github.com/cdxgen/cdxgen) 13.12 è l'immagine ufficiale. Entrambi leggono i sorgenti; chark il jar di Nimbus, il programma di age e i sorgenti degli altri tre. CBOMkit-theia cerca certificati, chiavi e configurazioni, non chiamate: nella tabella non c'entra.

**Questi numeri favoriscono chark.** Prima del confronto trovava 7 famiglie su 11 in Nimbus e nessuna negli ultimi tre progetti: le regole per il codice sorgente sono state scritte dopo, guardando anche questi cinque. In un progetto nuovo aspettati di meno.

- **Altri dieci progetti**, letti dopo aver scritto le regole e senza un riferimento (Authlib, Borg, jose, xml-crypto, OpenPGP.js, JWT.NET, NAPS2, net-ssh, rage, lcobucci/jwt): dove chiamano una libreria direttamente, chark trova gli algoritmi. Alcune lacune emerse lì sono state chiuse. Manca ancora una parte di ciò che passa da un file all'altro: in OpenPGP.js è la libreria stessa ad arrivare da una funzione di un altro file, in jose i nomi vengono da ciò che le funzioni restituiscono. Mancano anche il codice Cython di Borg e ciò che un progetto implementa da sé.
- **JavaScript**: in ssh2 quasi tutti i nomi vengono da tabelle nello stesso file della chiamata. chark segnala la chiamata come scelta a runtime, e i nomi come candidati.
- **Python**: a Paramiko manca Diffie-Hellman, calcolato con `pow()`.
- **Java**: la colonna di chark è il jar; dai sorgenti trova le stesse 11 famiglie. Nessun altro trova X25519 e ChaCha20, che Nimbus chiede a Tink, né PBKDF2, il cui nome è composto a runtime.
- **Go**: il binario contiene anche il codice delle librerie. chark segnala altre dieci famiglie, come DES e RC4, collegate ma che age non chiede.
- **Errori degli altri**: in Paramiko CBOMkit scambia la generazione di una chiave ML-KEM per X448, Ed448 ed Ed25519. Le due famiglie che ottiene solo così non sono contate. In SSH.NET cdxgen segnala DES e RC4 nelle righe che usano Triple DES.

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
- in Java e Go erano riconosciute poche librerie oltre a quelle della piattaforma.

## Limiti

- È un campione piccolo, scelto dagli autori di chark. I lock file di NuGet e Gradle non sono stati confrontati.
- Non misura le vulnerabilità. Per la crittografia c'è un progetto per linguaggio.
- Le immagini container non sono in queste misure. Su quattro (Alpine, Debian, Python, UBI 9) chark ha trovato tutte le vulnerabilità che Grype trova nei pacchetti di Debian e Alpine con i dati della distribuzione; delle 464 di una vecchia UBI 9 non ha trovato le 132 [senza una correzione](../guida/vulnerabilita.md#distributions).
