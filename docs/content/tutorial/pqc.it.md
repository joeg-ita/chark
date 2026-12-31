---
title: "Tutorial: piano di migrazione post-quantum di un'app Java"
description: "Trova RSA e curve ellittiche di un'applicazione Java, leggi le scadenze NIST ed europee e decidi quale libreria, chiave o certificato cambiare per primo."
---

# 3. Migrazione post-quantum

Un computer quantistico abbastanza grande romperebbe RSA e le curve ellittiche. Le autorità hanno fissato le date entro cui abbandonarle. In questo tutorial ottieni il piano di `shop` e decidi da dove cominciare.

## 1. Ottenere il piano

```console
$ chark pqc shop.war --target shop
Post-quantum readiness of shop.war on 2026-12-27
  nist-ir8547: NIST IR 8547, Transition to Post-Quantum Cryptography Standards (October 2026)
  eu-pqc-roadmap: EU coordinated roadmap for post-quantum cryptography, medium risk (1.1, June 2025)

5 crypto assets used: 2 quantum-vulnerable, 0 hybrid, 0 resistant, 1 weak already, 2 unknown; first deadline 2035-12-31, deprecated after 2030-12-31
```

## 2. Leggere cosa fare

Il piano raggruppa gli asset per ciò che li sostituisce, e dice quale aggiornamento rende disponibile il sostituto:

```text
certificate: Replace the certificates with ML-DSA-65 when the authority and the clients support it; until then prefer short validities
  - bcprov-jdk18on 1.77.00.0: upgrade to 1.79 for ML-DSA-44, ML-DSA-65, ML-DSA-87, SLH-DSA
  - JDK 24 has ML-KEM and ML-DSA (JEP 496 and 497); JDK 27 enables X25519MLKEM768 in TLS 1.3 (JEP 527)
    shop  deprecated after 2030-12-31, ends 2035-12-31  shop.example.com

protocol: Enable a post-quantum key exchange
  - TLS: version 1.3 with the group X25519MLKEM768
    shop  deprecated after 2030-12-31, ends 2035-12-31  TLS 1.2

TO REPLACE REGARDLESS OF QUANTUM COMPUTERS

hash: Replace the hash functions with SHA-256
    org.apache.logging.log4j:log4j-core 2.14.1  disallowed  MD5
```

## 3. Decidere da dove cominciare

1. **Ciò che è già debole.** MD5, SHA-1, DES e le chiavi corte sono un problema oggi.
2. **Lo scambio delle chiavi.** Il traffico registrato adesso si può decifrare in futuro. Per TLS 1.3 con `X25519MLKEM768` spesso basta una piattaforma più recente.
3. **Le librerie.** La tabella in fondo al piano elenca gli aggiornamenti. Conviene farli anche se nulla usa ancora i nuovi algoritmi. `chark simulate SCAN_ID` dice [che cosa dà ciascuno](../guida/simulazione.md).
4. **Certificati e firme.** Dipendono dalla tua autorità e dai tuoi client. Un certificato che scade prima del termine verrà sostituito comunque. [`chark trust`](../guida/fiducia.md) dice chi deve accettare per primo quelli nuovi.

Poi scrivi ciò che sai solo tu: quali hash non proteggono nulla, e per quanto tempo ciò che cifri deve restare segreto. Il piano [mette per primo ciò che è urgente](../guida/contesto.md).

## 4. Altre regole, stessa scansione

Un fornitore del governo degli Stati Uniti segue CNSA 2.0, che parte nel 2027. Non serve scansionare di nuovo:

```sh
chark report SCAN_ID -f pqc --profile cnsa2
chark report SCAN_ID -f html=plan.html --profile nist-ir8547,cnsa2   # per le persone
```

## 5. Non tornare indietro

```sh
chark diff "$LAST_RELEASE" "$NEW" --fail-on crypto
```

Esce con `1` se la release aggiunge usi di crittografia debole o vulnerabile al quantum.

## Passi successivi

- Profili, date e limiti: [Readiness post-quantum](../guida/post-quantum.md).
- Come vengono trovati gli algoritmi: [Crittografia](../guida/crittografia.md).
