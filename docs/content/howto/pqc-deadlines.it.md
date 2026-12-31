---
title: "Scadenze post-quantum: NIST IR 8547, CNSA 2.0, UE, BSI"
description: "Entro quando sostituire RSA e curve ellittiche: le date di NIST IR 8547, CNSA 2.0, roadmap UE, BSI TR-02102 e Chrome in una tabella, con le fonti."
---

# Scadenze post-quantum

Fino a quando RSA, Diffie-Hellman e le curve ellittiche sono ammessi dipende da chi stabilisce le regole per te. Queste sono le date in vigore il 31 dicembre 2026.

| Chi | Scambio di chiavi | Firme |
|---|---|---|
| [NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547), ottobre 2026 | Sconsigliati dopo il 2030, vietati dopo il 2035 | Lo stesso |
| Agenzie federali USA (OMB M-26-15), per risorse di alto valore e sistemi ad alto impatto | Entro il 31 dicembre 2030 | Entro il 31 dicembre 2031 |
| [NSA CNSA 2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF), sistemi USA di sicurezza nazionale | Nuovi acquisti dal 1° gennaio 2027, tutto entro la fine del 2031 | Lo stesso |
| [Roadmap UE](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography), rischio alto | Entro la fine del 2030 | Lo stesso |
| Roadmap UE, rischio medio | Entro la fine del 2035 | Lo stesso |
| [BSI TR-02102-1](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf), Germania | Non da soli dopo il 2031 | Non da sole dopo il 2035; DSA non dopo il 2029 |
| [Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/), siti web pubblici | – | Nessuna autorità con chiave ECDSA P-256 dal 15 marzo 2027 |

!!! warning "Una lettura, non un parere legale"
    Leggi i documenti prima di decidere. Quello dell'NSA non si è potuto scaricare da qui: la sua riga viene da estratti e da fonti secondarie, che concordano.

## Gli errori più comuni

- **Una chiave più lunga non fa guadagnare tempo.** Per il NIST RSA-4096 e P-384 finiscono insieme a RSA-2048. La bozza del 2024 risparmiava ai più forti la prima data; il documento finale no.
- **"Sconsigliato" non è "vietato".** Dopo il 2030 l'uso è un rischio che qualcuno deve accettare, dopo il 2035 non è più ammesso.
- **CNSA 2.0 vuole i parametri più grandi**: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384 o SHA-512. ML-KEM-768 va bene per il NIST, non per CNSA.
- **Le vecchie date di CNSA 2.0**, per categoria di prodotto e fino al 2033, non sono più in vigore.
- **Per l'UE il rischio dipende dai dati**: se devono restare segreti per dieci anni o più, la data è il 2030.
- **Chrome parla delle autorità pubbliche.** Quelle di una rete privata, di cui ti fidi localmente, non sono toccate.

## Quale data viene prima per te

Per la cifratura la data che conta è spesso precedente a quella delle regole. Chi registra oggi il tuo traffico potrà leggerlo quando esisterà un computer quantistico. Se i dati devono restare segreti fino al 2040, cambiare nel 2035 è tardi.

Quindi, in quest'ordine:

1. Lo scambio di chiavi, a partire dai dati che devono restare segreti più a lungo.
2. Le firme difficili da cambiare: firmware e radici di fiducia nell'hardware.
3. Le altre firme e i certificati.

## Vedere le date sul proprio software

chark trova gli algoritmi in un artefatto e scrive accanto a ciascuno la data delle regole che scegli:

```console
$ chark-server try wiremock-standalone-3.9.1.jar -f pqc --profile nist-ir8547,cnsa2,eu-pqc-high-risk
ASSET                 QUANTUM     NIST-IR8547                                   CNSA2                                         EU-PQC-HIGH-RISK
MD5                   weak        disallowed                                    deprecated after 2026-12-31, ends 2031-12-31  -
RSA                   vulnerable  deprecated after 2030-12-31, ends 2035-12-31  deprecated after 2026-12-31, ends 2031-12-31  allowed until 2030-12-31
RSA-2048 private key  vulnerable  deprecated after 2030-12-31, ends 2035-12-31  deprecated after 2026-12-31, ends 2031-12-31  allowed until 2030-12-31
```

Qui si vedono solo tre righe. Il jar è [pubblico](cbom-from-jar.md#one-command) e c'è un profilo per ogni riga della tabella, tranne quelle delle agenzie federali e di Chrome.

## Prossimi passi

- [Readiness post-quantum](../guida/post-quantum.md): i profili, e come scrivere il tuo.
- [Che cosa protegge la crittografia](../guida/contesto.md): di' per quanto i dati devono restare segreti, e il piano mette per primo ciò che è in ritardo.
- [Trovare RSA in un'applicazione Java](find-rsa-java.md).
