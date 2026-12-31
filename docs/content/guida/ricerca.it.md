---
title: "Trovare quali applicazioni usano log4j, una CVE o RSA"
description: "Cerca in tutti i progetti insieme un componente, una CVE, un algoritmo, un certificato o una chiave privata, e scopri che cosa la ricerca non vede."
---

# Cercare tra i progetti

Dove si usa log4j? Chi ha questa CVE? Chi usa ancora MD5, o questa chiave privata? Il server risponde subito, senza scansionare: cerca nell'ultimo risultato di ogni target dei progetti che puoi vedere.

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

## Un algoritmo, un certificato, una chiave { #crypto }

```sh
chark search crypto MD5
chark search crypto "RSA*" --library "bcprov-*"     # dove il codice chiama Bouncy Castle
chark search crypto --quantum vulnerable --type certificate
chark search crypto --fingerprint 3f1a…             # ogni target con questo certificato o questa chiave
```

```text
PROJECT  TARGET    NAME      QUANTUM     USED BY  LIBRARY              PLACES  SCAN
billing  invoices  RSA-2048  vulnerable           cryptography 41.0.0  3       6f1c…
```

- Il **nome** è quello di un algoritmo (`AES-128-ECB`), di una famiglia (`RSA`), di un protocollo (`TLS 1.0`) o di un certificato. Certificati e chiavi si trovano anche con il loro algoritmo.
- `--quantum` è che cosa [significa per lui un computer quantistico](post-quantum.md#verdicts): `vulnerable`, `weak`, `hybrid`, `resistant`, `unknown`.
- `--fingerprint` è lo SHA-256 di un certificato o, per una chiave, della sua chiave pubblica (`openssl pkey -in key.pem -pubout -outform DER | openssl dgst -sha256`). Una chiave privata che si trova in più target è un solo segreto da sostituire ovunque.
- `USED BY` è vuoto se è il target stesso, `LIBRARY` se [non si sa](crittografia.md#called) quale libreria chiama il codice.

Si cerca solo ciò che è usato, non ciò che una libreria offre: per quello cerca la [libreria](#component).

## Quando l'elenco è vuoto { #empty }

Un elenco vuoto significa «non negli ultimi risultati», non «da nessuna parte». Ciò che la ricerca non ha potuto vedere è detto su stderr, e in `coverage` nell'API:

| Nota | Significato |
|---|---|
| `components without vulnerability data` | Di quei componenti non si sa: potrebbero essere affetti. |
| `the cryptography of … targets was not looked for` | Lì i plugin che la trovano sono disabilitati. |
| `not searchable, or not yet` | Il server sta ancora leggendo quei risultati, o uno non è leggibile. Dopo un aggiornamento di chark li legge tutti: qualche minuto. |
| `a version that cannot be compared` | Con `--version`, i componenti senza una versione valida non sono elencati. Cerca senza per vederli. |

Non si cerca mai in: target senza una scansione riuscita, scansioni `--as-of` una data, risultati precedenti all'ultimo, [progetti archiviati](progetti.md).

## Chi vede cosa

Solo i progetti di cui sei membro; `system-admin` e `auditor` li vedono tutti. Una API key vede solo il suo progetto. L'opzione `--project` non conta.

Le rotte sono `GET /search/components`, `GET /search/vulnerabilities` e `GET /search/crypto`: vedi [API HTTP](api.md#routes).
