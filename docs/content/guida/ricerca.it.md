# Cercare tra i progetti

Dove si usa log4j? Chi ha questa CVE? Il server risponde subito, senza scansionare: cerca nell'ultimo risultato di ogni target dei progetti che puoi vedere.

## Un componente { #component }

```sh
chark search component log4j-core                              # qualsiasi versione
chark search component log4j-core --version "<2.15.0"
chark search component "org.springframework:*" --version "5.3.*"
```

```text
PROJECT  TARGET    COMPONENT                            VERSION  ECOSYSTEM  SCAN
billing  invoices  org.apache.logging.log4j:log4j-core  2.14.1   maven      6f1c…
shop     checkout  org.apache.logging.log4j:log4j-core  2.13.0   maven      0b7e…
```

- Il **nome** è intero, con o senza il gruppo; `*` sta per qualsiasi cosa e le maiuscole non contano.
- `--version` accetta una versione (`2.14.1`), una famiglia (`2.14.*`) o dei limiti (`">=2.0, <2.15"`), confrontati con le regole dell'ecosistema.
- `--ecosystem` distingue i pacchetti con lo stesso nome, per esempio `npm`.

`chark report SCAN_ID` dice in quali file si trova.

## Una vulnerabilità { #vulnerability }

```sh
chark search vulnerability CVE-2021-44228        # anche GHSA-…, GO-…
chark search vulnerability --exploited           # tutte quelle usate negli attacchi
chark search vulnerability --severity critical
```

La colonna `ASSESSMENT` ha lo stato di una [valutazione](vex.md): con `not_affected` e `fixed` il target non è a rischio.

Una vulnerabilità pubblicata oggi si trova appena il server ha i nuovi dati e ha [ricontrollato i target](vulnerabilita.md#recheck). Se non puoi aspettare, cerca il componente con le sue versioni.

## Quando l'elenco è vuoto { #empty }

Un elenco vuoto significa «non negli ultimi risultati», non «da nessuna parte». Ciò che la ricerca non ha potuto vedere è detto su stderr, e in `coverage` nell'API:

| Nota | Significato |
|---|---|
| `components without vulnerability data` | Di quei componenti non si sa: potrebbero essere affetti. |
| `not searchable, or not yet` | Il server sta ancora leggendo quei risultati, o uno non è leggibile. Dopo un aggiornamento di chark li legge tutti: qualche minuto. |
| `a version that cannot be compared` | Con `--version`, i componenti senza una versione valida non sono elencati. Cerca senza per vederli. |

Non si cerca mai in: target senza una scansione riuscita, scansioni `--as-of` una data, risultati precedenti all'ultimo, [progetti archiviati](progetti.md).

## Chi vede cosa

Solo i progetti di cui sei membro; `system-admin` e `auditor` li vedono tutti. Una API key vede solo il suo progetto. L'opzione `--project` non conta.

Le rotte sono `GET /search/components` e `GET /search/vulnerabilities`: vedi [API HTTP](api.md#routes).
