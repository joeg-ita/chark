# Vulnerabilità

Le scansioni confrontano i componenti con una copia dei database pubblici, conservata nel database del server. Come caricarla e aggiornarla è in [Database delle vulnerabilità](../operazioni/vulndb.md).

## Fonti

| Fonte | Cosa dà |
|---|---|
| **OSV** (avvisi di GitHub, Go, PyPA, RustSec) | Quali versioni sono affette, per Maven, Go, PyPI, npm, NuGet, Packagist, crates.io e RubyGems. Solo questi decidono se un componente è affetto. |
| **CISA KEV** | Ciò che è usato in attacchi reali. |
| **EPSS** | La probabilità di un attacco nei prossimi 30 giorni. |
| **NVD** | Gravità, CVSS e CWE quando nessun avviso li dà, cosa comune per Go. I report lo dicono. |
| **EUVD** | Gli identificativi europei, come alias. |

Gli avvisi sulla stessa vulnerabilità vengono uniti, con il CVE come ID. La gravità è la più alta dichiarata da una fonte, o quella del punteggio CVSS.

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

Non contano le dipendenze di sviluppo e ciò che una [valutazione](vex.md) dichiara non affetto. Se il server non ha dati per un ecosistema dell'artefatto il codice di uscita è `2`. Per regole più ricche ci sono le [policy](policy.md).

## Cosa sapevamo quel giorno { #as-of }

```sh
chark scan shop.war --as-of 2026-12-31
```

Confronta con ciò che questo server sapeva alla fine di quel giorno: serve a rispondere a un audit, o a capire perché una release era passata. Accetta anche un istante in RFC 3339.

La storia comincia dal primo aggiornamento di un server con questa funzione. I punteggi EPSS non ne hanno, quindi vengono omessi.

## Limiti

- I pacchetti di Conan e vcpkg (C e C++) non sono in nessun database pubblico: vengono segnalati come [non controllati](scansioni.md#ecosystems).
- Gli avvisi di RustSec sui crate abbandonati sono esclusi: non sono vulnerabilità.
- Un componente senza versione esatta non si può confrontare: i report dicono quanti sono.
- Il confronto è sul pacchetto. Se il codice vulnerabile sia presente si sa solo per i [binari Go](vex.md#go).
- Un risultato è vecchio quanto la sua scansione: per usare dati più recenti, scansiona di nuovo.
