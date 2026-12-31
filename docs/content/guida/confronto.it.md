---
title: "Confrontare due SBOM: vulnerabilità e crittografia nuove"
description: "Confronta due release: quali componenti sono cambiati, quali vulnerabilità sono nuove e perché, quale crittografia debole o vulnerabile è stata aggiunta."
---

# Confrontare le scansioni

`chark diff VECCHIA NUOVA` confronta due scansioni dello stesso progetto: componenti, vulnerabilità e crittografia usata.

```console
$ chark diff $OLD $NEW
CHANGE   COMPONENT                            ECOSYSTEM  FROM       TO
changed  org.apache.logging.log4j:log4j-core  maven      2.14.1     2.17.1

CHANGE    VULNERABILITY   SEVERITY  EXPLOITED  COMPONENT                            VERSION  FIXED IN  CAUSE
resolved  CVE-2021-44228  critical  yes        org.apache.logging.log4j:log4j-core  2.14.1   2.15.0    components

cryptography: no changes
```

## Perché una vulnerabilità è nuova

| `CAUSE` | Significato |
|---|---|
| `components` | L'ha portata, o risolta, la release: un componente è stato aggiunto, tolto o ha cambiato versione. |
| `data` | I componenti sono gli stessi: tra le due scansioni sono cambiati i dati o ciò che si sa in merito. |

La differenza conta: la prima è opera di chi ha preparato la release, la seconda ci sarebbe anche nella versione in produzione.

## Come gate

```sh
chark diff $OLD $NEW --fail-on high      # vulnerabilità nuove, high o critical
chark diff $OLD $NEW --fail-on kev       # nuove, o da poco note come sfruttate
chark diff $OLD $NEW --fail-on crypto    # nuovi usi di crittografia debole o vulnerabile al quantum
```

Esce con `1` se c'è qualcosa di nuovo, con `2` se una delle scansioni non ha verificato le vulnerabilità, o se la seconda ha più componenti che [non si sono potuti controllare](vulnerabilita.md#unchecked). Non contano le dipendenze di sviluppo, né la crittografia [dichiarata innocua](contesto.md).

!!! tip "Stesso nome, stessa applicazione"
    L'applicazione stessa è un componente, con il nome del suo file. Se le due scansioni sono di `shop-1.4.war` e `shop-1.5.war`, risulta tolta e aggiunta, insieme alla crittografia che usa. Nella pipeline, scansiona un file con un nome costante.
