---
title: "Strumenti CBOM a confronto: CBOMkit, cdxgen e chark"
description: "Quale strumento open source usare per un CBOM: che cosa leggono CBOMkit, cdxgen e chark, che cosa fa meglio ciascuno e quanto trova in 19 progetti."
---

# Strumenti CBOM a confronto

Tre strumenti open source scrivono un CBOM in CycloneDX: [CBOMkit](https://github.com/cbomkit/cbomkit), [cdxgen](https://github.com/cdxgen/cdxgen) e chark. Tutti hanno la licenza Apache 2.0.

!!! note "Chi scrive"
    Questa pagina è degli autori di chark. Le funzioni degli altri vengono dalla loro documentazione, letta il 31 dicembre 2026. Se qualcosa è sbagliato, [segnalalo](https://github.com/joeg-ita/chark/issues).

## Quale scegliere

- **CBOMkit** se usi già SonarQube, perché il suo motore ne è un plugin e mostra lì i risultati; o se ti interessano soprattutto chiavi e certificati in molti formati, come OpenPGP, JWK, WireGuard e i secret di Kubernetes.
- **cdxgen** se vuoi un solo strumento per molti tipi di bill of materials, o vedere che cosa fa un programma mentre gira: `tracebom` registra la crittografia di un comando.
- **chark** se hai l'artefatto compilato, o codice in molti linguaggi, e vuoi sapere quale libreria aggiornare e che cos'altro cambia con lei.

Scrivono lo stesso formato, quindi puoi usarne più di uno.

## Che cosa leggono

| | CBOMkit | cdxgen | chark |
|---|---|---|---|
| Algoritmi nel codice sorgente | Java, Python, C#; Go e C/C++ in build personalizzate | JavaScript, TypeScript, Java, Python, Go, Rust, Kotlin, .NET, C/C++, PHP, Ruby, Swift e Scala, con profondità diversa | [17 linguaggi](../guida/crittografia.md#source) |
| Algoritmi nelle classi Java compilate | No: non apre i jar | Legge il bytecode dei jar; quanto trova della loro crittografia non è stato provato | ✅ |
| Certificati e chiavi | ✅ il maggior numero di formati | ✅ | ✅ |
| Impostazioni TLS e SSH | OpenSSL | ✅ il maggior numero di programmi, più Terraform e Kubernetes | [OpenSSH, OpenSSL, nginx, Apache, HAProxy, Tomcat](../guida/crittografia.md) |
| Immagini container | ✅ | ✅ | ✅ |
| Durante l'esecuzione di un programma | | ✅ | |
| Piano post-quantum | Una regola per P-256 | ✅ NIST e CNSA 2.0 | ✅ [NIST, CNSA 2.0, UE, BSI, il tuo](../guida/post-quantum.md) |
| Regole che fermano una build | ✅ CEL | ✅ audit | ✅ [Rego](../guida/policy.md), con un server |

## Quanto trovano

Il 30 dicembre 2026 i tre strumenti hanno letto il codice sorgente di 19 progetti, scelti con una regola fissata prima. La domanda era quali famiglie di algoritmi, come AES o RSA, trovasse ciascuno:

| | CBOMkit | cdxgen | chark |
|---|--:|--:|--:|
| I 19 progetti, 136 famiglie | – | 38 | 130 |
| I cinque letti da CBOMkit, 30 famiglie | 23 | 18 | 30 |

Leggi questi numeri con cautela:

- L'elenco di ciò che c'era da trovare l'hanno scritto gli autori di chark.
- I progetti Java non sono stati compilati, e con una build CBOMkit può trovare di più. cdxgen non ha finito su alcuni progetti e la versione provata escludeva apposta gli algoritmi senza un OID noto.
- Le versioni erano `cbomkit-action` 2.4.0 e cdxgen 13.12.0. La versione 3 di CBOMkit, ora in beta, non è stata provata.
- Certificati, chiavi e impostazioni non sono stati misurati: lì gli altri possono fare meglio.

Gli strumenti sono stati eseguiti senza rete, tranne cdxgen sui progetti Go, e con circa 5 GB di memoria. I progetti, la regola che li ha scelti e ciò che chark non ha trovato sono in [Accuratezza](../concetti/accuratezza.md#cryptography).

## Provarli sul proprio codice

Il tuo progetto conta più di qualsiasi tabella. Esegui ogni strumento e controlla a mano dieci punti che uno trova e un altro no:

```sh
chark-server try ./my-repo -f cbom-json=chark.json     # non serve un server
cbom -o cdxgen.json ./my-repo                          # cdxgen
cbomkit scan code ./my-repo -o cbomkit.json            # CBOMkit 3, beta
```

Il comando di chark è in [Provarlo senza installare](../guida/prova.md); quelli degli altri sono nella loro documentazione.
