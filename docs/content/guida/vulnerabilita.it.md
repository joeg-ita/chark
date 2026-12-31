---
title: "Scansione delle vulnerabilità con OSV, KEV, EPSS e NVD"
description: "Come chark confronta i componenti con OSV, CISA KEV, EPSS, NVD ed EUVD, ferma una pipeline con --fail-on e dichiara ciò che non ha potuto controllare."
---

# Vulnerabilità

Le scansioni confrontano i componenti con una copia dei database pubblici, conservata nel database del server. Come caricarla e aggiornarla è in [Database delle vulnerabilità](../operazioni/vulndb.md).

## Fonti

| Fonte | Cosa dà |
|---|---|
| **OSV** (avvisi di GitHub, Go, PyPA, RustSec) | Quali versioni sono affette, per Maven, Go, PyPI, npm, NuGet, Packagist, crates.io, RubyGems, Pub (Dart), Hex (Elixir, Erlang) e i pacchetti Swift, per le GitHub Actions, e per i pacchetti delle [distribuzioni](#distributions). |
| **FriendsOfPHP**, **ruby-advisory-db** | Gli avvisi di due comunità, per Composer e RubyGems. Aggiungono ciò che OSV non ha. |
| **CISA KEV** | Ciò che è usato in attacchi reali. |
| **EPSS** | La probabilità di un attacco nei prossimi 30 giorni. |
| **NVD** | Gravità, CVSS e CWE quando nessun avviso li dà, cosa comune per Go. I report lo dicono. Per [C e C++](#cpp), anche quali versioni sono colpite. |
| **EUVD** | Gli identificativi europei, come alias. |

Gli avvisi sulla stessa vulnerabilità vengono uniti, con il CVE come ID; un avviso su più CVE diventa una vulnerabilità per ciascuno. La gravità è la più alta dichiarata da una fonte, o quella del punteggio CVSS.

## C e C++ { #cpp }

Le librerie di Conan e vcpkg vengono confrontate con le versioni indicate nel NVD, usando un elenco di circa 220 nomi contenuto in chark. È meno preciso degli avvisi degli altri ecosistemi:

- **Le librerie fuori elenco** non vengono controllate. Un avviso le nomina, e l'ecosistema risulta `unchecked`. Gli strumenti di build danno solo l'avviso.
- **CVE senza versioni**: il NVD non le analizza più tutte, e per la maggior parte di quelle del 2026 non dice cosa è colpito. Se il testo di una sembra riguardare una tua libreria, un avviso ne riporta l'ID, fino a cinque per libreria: leggile sul sito del NVD. Non sono nei risultati e non fermano `--fail-on`.
- **Le patch** del gestore di pacchetti non sono note: un port corretto con il vecchio numero di versione viene comunque segnalato. Una [valutazione](vex.md) può dirlo.

## Distribuzioni Linux { #distributions }

Una distribuzione corregge una vulnerabilità nella versione che ha già, quindi chark confronta i suoi pacchetti con ciò che dice la distribuzione stessa, per ogni release:

| Distribuzione | Dati |
|---|---|
| Debian, Alpine | Attivi di default. Debian dice anche ciò che non ha corretto; quello che considera non importante è `low`. |
| Red Hat, Rocky Linux, AlmaLinux | Attivi di default. Solo ciò che ha una correzione: una vulnerabilità che Red Hat non ha ancora corretto, o non correggerà, non viene trovata. |
| Ubuntu, Wolfi | Da [aggiungere](../operazioni/vulndb.md): i loro dati sono grandi. |

Una release senza dati, come una instabile, è `unchecked` e un avviso la nomina; lo stesso vale per le altre distribuzioni, e per i pacchetti dei moduli RPM, perché gli avvisi non dicono di quale stream sono. `--fail-on` esce con `2`.

## Come gate

```sh
chark scan shop.war --fail-on high     # high o critical
chark scan shop.war --fail-on kev      # note come sfruttate
```

| Soglia | Esce con 1 per |
|---|---|
| `critical`, `high`, `medium`, `low` | Quella gravità o una più alta. |
| `unknown` | Qualsiasi vulnerabilità, anche senza gravità. |
| `kev` | Quelle nel catalogo CISA, qualunque sia la gravità. |

Non contano le dipendenze di sviluppo, ciò che è solo nei [test](scansioni.md#tests) e ciò che una [valutazione](vex.md) dichiara non affetto. Per regole più ricche ci sono le [policy](policy.md).

### Ciò che non è stato controllato { #unchecked }

`--fail-on` esce con `2` se non può dire che va tutto bene:

- il server non ha dati per un ecosistema dell'artefatto;
- alcuni componenti non hanno nome o versione esatti, come quelli di un manifest senza il suo lock file;
- non c'era nessun componente da controllare.

Una vulnerabilità oltre la soglia prevale: il codice di uscita è `1`. Per accettare ciò che manca, e ricevere solo un avviso, aggiungi `--allow-unchecked`:

```sh
chark scan . --fail-on high --allow-unchecked
```

## Cosa sapevamo quel giorno { #as-of }

```sh
chark scan shop.war --as-of 2026-12-31
```

Confronta con ciò che questo server sapeva alla fine di quel giorno: serve a rispondere a un audit, o a capire perché una release era passata. Accetta anche un istante in RFC 3339.

La storia comincia dal primo aggiornamento di un server con questa funzione. I punteggi EPSS non ne hanno, quindi vengono omessi.

## Vulnerabilità nuove in scansioni vecchie { #recheck }

Una vulnerabilità viene spesso pubblicata dopo la release che la contiene. Quando [i dati del server cambiano](../operazioni/vulndb.md), chark confronta di nuovo l'ultima scansione di ogni target, senza bisogno dell'artefatto:

- **Stesso esito**: cambia solo la data (`checked` in `chark scans show`).
- **Esito diverso**: c'è una nuova scansione di `chark-server`, con gli stessi componenti. La precedente resta com'era, e così ciò che la pipeline aveva deciso.

```sh
chark scans list --target shop            # BY è chark-server
chark scans show SCAN_ID                  # "recheck of" è la scansione precedente
chark diff PREVIOUS_ID SCAN_ID            # cosa è nuovo, ora sfruttato, o ritirato
```

L'esito è diverso se una vulnerabilità compare o sparisce, cambia severità, è ora usata negli attacchi, o se un ecosistema ora ha dati. Il solo punteggio EPSS non basta. Valgono le [valutazioni](vex.md) di oggi. `chark scan` dà l'esito di quel momento: il ricontrollo arriva dopo, circa dieci minuti dopo la fine di un aggiornamento.

Per essere avvisato, aggiungi un [webhook](notifiche.md).

Non vengono ricontrollate le scansioni `--as-of` una data, quelle precedenti all'ultima di un target, e i progetti archiviati. Se la conservazione del progetto ha eliminato l'ultima scansione di un target, nessuno lo sorveglia: scansionalo di nuovo.

!!! note "Binari Go"
    Se le funzioni vulnerabili sono nel binario si sa solo leggendolo. Ciò che la scansione aveva trovato resta valido; per le vulnerabilità pubblicate dopo, un avviso dice quante richiedono una nuova scansione.

## Limiti

- Per C e C++ si controllano solo le [librerie più comuni](#cpp).
- Gli avvisi di RustSec sui crate abbandonati sono esclusi: non sono vulnerabilità.
- Un componente senza versione esatta non si può confrontare: i report dicono quanti sono, e [`--fail-on`](#unchecked) esce con `2`.
- CocoaPods non ha un database pubblico: i suoi pacchetti sono elencati, non controllati.
- Il confronto è sul pacchetto. Se il codice vulnerabile sia presente si sa solo per i [binari Go](vex.md#go).
- Un ricontrollo ha dati nuovi, ma i componenti e le regole della vecchia scansione: dopo un aggiornamento di chark, o se l'artefatto è cambiato, scansiona di nuovo.
