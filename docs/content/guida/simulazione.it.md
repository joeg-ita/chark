---
title: "Simulare gli aggiornamenti delle dipendenze prima di farli"
description: "Scopri quali vulnerabilità un aggiornamento risolve o introduce e quali algoritmi post-quantum offre, prima di toccare il codice e senza scansionare."
---

# Simulare gli aggiornamenti

`chark simulate` risponde a «e se»: se questi componenti avessero un'altra versione, quali vulnerabilità sparirebbero, quali arriverebbero, e quali passi del [piano post-quantum](post-quantum.md) diventerebbero possibili? Lavora su una scansione già fatta e non salva nulla.

## Lascia proporre a chark { #suggest }

Senza componenti cerca da sé gli aggiornamenti. Questo è un repository con pochi avvisi di prova: con i dati veri le versioni sono più alte.

```console
$ chark simulate $SCAN
UPGRADES
COMPONENT                            ECOSYSTEM  FROM    TO              RESOLVES  INTRODUCES  ENABLES
org.apache.logging.log4j:log4j-core  maven      2.14.1  2.16.0          2         -           -
cryptography                         pypi       41.0.0  49.0.0 (major)  -         -           2
django                               pypi       3.2.0   3.2.5           1         -           -

VULNERABILITIES
CHANGE    VULNERABILITY   SEVERITY  EXPLOITED  COMPONENT                            VERSION
resolved  CVE-2021-35042  critical  -          django                               3.2.0
resolved  CVE-2021-44228  critical  yes        org.apache.logging.log4j:log4j-core  2.14.1
resolved  CVE-2021-45046  critical  -          org.apache.logging.log4j:log4j-core  2.14.1

POST-QUANTUM PLAN
STATE    KIND        ASSETS                 USED BY               WITH
enabled  public key  RSA-2048               (the target), in web  cryptography 49.0.0
enabled  signature   RSA-PKCS1-1.5-SHA-256  (the target), in web  cryptography 49.0.0

vulnerabilities before: 3 critical, 0 high, 0 medium, 0 low, 0 unknown; 1 exploited
vulnerabilities after:  0 critical, 0 high, 0 medium, 0 low, 0 unknown; 0 exploited
note: what the new versions depend on, and whether the code works with them, is not simulated
```

Per ogni componente prende la **versione più bassa nota che risolve tutto**, e controlla anche quella. Log4j 2.15.0 risolve CVE-2021-44228 ma ha CVE-2021-45046, quindi la proposta è una versione successiva. Un'anteprima, come `2.0.0-rc1`, è proposta solo se non c'è altro.

```sh
chark simulate $SCAN --suggest vulnerabilities --severity high   # ciò che serve per superare --fail-on high
chark simulate $SCAN --suggest pqc                               # solo per il piano di migrazione
```

Le dipendenze di sviluppo sono escluse, e così ciò che una [valutazione](vex.md) dice non affetto.

## Prova le tue versioni { #versions }

```sh
chark simulate $SCAN cryptography@49.0.0 org.apache.logging.log4j:log4j-core@2.17.1
chark simulate $SCAN lodash@4.17.20=4.17.21              # solo dove è 4.17.20
chark simulate $SCAN django@4.2.7 --suggest vulnerabilities   # la tua, e le altre proposte
```

Una versione sostituisce tutte le precedenti nel target. Se un nome è in più di un ecosistema, aggiungi `--ecosystem`. chark non controlla che la versione sia stata pubblicata.

## Leggere il risultato

| Colonna | Significato |
|---|---|
| `(major)` | Cambia il primo numero, o il secondo dopo uno `0`: può servire cambiare il codice. |
| `RESOLVES`, `INTRODUCES` | Le vulnerabilità che spariscono, e quelle che la nuova versione porta. |
| `ENABLES` | I passi del piano per cui una libreria ha poi gli algoritmi. |

| `STATE` di un passo | Significato |
|---|---|
| `ready` | Una libreria ha già ciò che serve. |
| `enabled` | Lo ha con questi aggiornamenti. |
| `upgradable` | Lo darebbe un altro aggiornamento, nell'ultima colonna. |
| `blocked` | Nessuna libreria del target ha una versione nota che lo offre. La piattaforma potrebbe: vedi `chark pqc`. |

In ogni stato il codice è ancora da cambiare: un aggiornamento rende disponibili i nuovi algoritmi, non li usa. I passi sui protocolli non ci sono, perché dipendono dalla configurazione.

`NOT SOLVED` ha ciò che nessun aggiornamento risolve, e perché.

## Che cosa non sa { #limits }

- **Da che cosa dipendono le nuove versioni.** Possono portare altri componenti, o chiedere altre versioni. Dopo l'aggiornamento scansiona di nuovo.
- **Se il codice funziona** con quelle versioni.
- **I pacchetti del sistema operativo**: sono contati, non simulati. Aggiorna il sistema o l'immagine di base.
- **Le copie dentro un'altra libreria** (shaded o relocated): cambiano con la libreria che le contiene.
- **I binari Go**: se le funzioni vulnerabili non c'erano, si assume che valga anche per la nuova versione.
- Ciò che non aveva dati sulle vulnerabilità resta non controllato, e le note lo dicono.

Prima e dopo sono confrontati entrambi con i dati di oggi, quindi la differenza viene solo dalle versioni. Per una scansione fatta con `--as-of` sono i dati di quel giorno.

La pagina **Upgrades** di una scansione nell'[interfaccia web](web.md) fa lo stesso, e così `POST …/scans/{scan}/simulate` nell'[API](api.md#routes).
