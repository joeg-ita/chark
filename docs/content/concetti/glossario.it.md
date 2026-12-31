---
title: "Glossario: SBOM, CBOM, VEX, PURL, KEV, EPSS e altri"
description: "Definizioni brevi dei termini della sicurezza della supply chain e della crittografia post-quantum usati in questa documentazione: SBOM, CBOM, VEX, KEV, EPSS."
---

# Glossario

**API key**
:   Credenziale di un'automazione, legata a un solo progetto con il ruolo `scanner` o `viewer`. Vedi [Progetti, ruoli e chiavi](../guida/progetti.md).

**CBOM**
:   *Cryptography Bill of Materials*: l'inventario di algoritmi, protocolli, certificati e chiavi. chark la scrive in CycloneDX.

**Crypto-agility**
:   Quanto facilmente un'applicazione può cambiare algoritmo. Nel [piano](../guida/post-quantum.md) è l'aggiornamento che rende disponibile il sostituto.

**EPSS**
:   *Exploit Prediction Scoring System*: la probabilità che una vulnerabilità venga attaccata nei prossimi 30 giorni.

**EUVD**
:   *European Vulnerability Database*, gestito da ENISA. chark ne mostra gli identificativi come alias.

**Gate**
:   Ciò che trasforma una scansione in un codice di uscita: `--fail-on` o una policy.

**KEV**
:   *Known Exploited Vulnerabilities*: il catalogo CISA di quelle usate in attacchi reali.

**Libreria rilocata**
:   Una libreria copiata dentro un'altra sotto un package diverso (`io.grpc.netty.shaded.io.netty`).

**OSV**
:   Il formato e il database delle vulnerabilità per pacchetto, che raccoglie tra gli altri quelli di GitHub, Go e PyPA.

**PQC**
:   *Post-Quantum Cryptography*: algoritmi che resistono ai computer quantistici, come ML-KEM e ML-DSA.

**Profilo**
:   Le regole di un'autorità su quali algoritmi sono ammessi, e fino a quando.

**purl**
:   *Package URL*, l'identificativo di un componente: `pkg:maven/org.bouncycastle/bcprov-jdk18on@1.79`.

**Reachability**
:   Se il codice vulnerabile può essere eseguito. chark dice se è *presente* in un binario Go.

**SBOM**
:   *Software Bill of Materials*: l'inventario dei componenti.

**Snapshot**
:   I dati sulle vulnerabilità in un file firmato, per un server senza Internet.

**Target**
:   Un'applicazione di un progetto: un repository o un artefatto, con le sue scansioni.

**VEX**
:   *Vulnerability Exploitability eXchange*: una dichiarazione che dice se una vulnerabilità riguarda un prodotto. chark legge e scrive OpenVEX.
