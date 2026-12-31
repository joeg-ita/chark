---
title: "Come trovare RSA ed ECDSA in un'applicazione Java"
description: "Trova dove un'applicazione Java usa RSA, ECDSA, ECDH e gli altri algoritmi che un computer quantistico rompe: classi, keystore e certificati."
---

# Trovare RSA in un'applicazione Java

RSA, Diffie-Hellman e le curve ellittiche vanno abbandonati, perché un computer quantistico li rompe. La prima domanda è dove sono.

## Perché non basta cercare il testo

- **Le dipendenze sono compilate.** In un file class `KeyPairGenerator`, `getInstance` e `"RSA"` sono tre voci separate: la riga che cercheresti non c'è.
- **La parola non è l'uso.** `RSA` compare anche in tabelle di nomi, commenti e test.
- **Chiavi e certificati non contengono parole.** Una chiave RSA in un keystore JKS è binaria.

## Scansionare l'applicazione

```sh
chark-server try wiremock-standalone-3.9.1.jar -f cbom-json=cbom.json
```

Puoi dargli un jar, un war, una directory o un repository. Il jar dell'esempio è [pubblico](cbom-from-jar.md#one-command) e `try` [non richiede un server](../guida/prova.md).

Poi chiedi ciò che un computer quantistico rompe, con la posizione:

```console
$ jq -r '.components[]
    | select(any(.properties[]?; .name == "chark:pqc:quantum" and .value == "vulnerable"))
    | .name as $n | .evidence.occurrences[]? | "\($n): \(.location):\(.line // "")"' cbom.json
RSA: wiremock-standalone-3.9.1.jar!/com/github/tomakehurst/wiremock/http/ssl/CertificateAuthority.class:49
Tom Akehurst: wiremock-standalone-3.9.1.jar!/keystore:
RSA-2048 private key: wiremock-standalone-3.9.1.jar!/keystore:
```

Tre risultati, di tre tipi:

1. **Codice**: la classe `CertificateAuthority` crea chiavi RSA, alla riga 49.
2. **Un certificato**, nel keystore del programma, con il nome del titolare.
3. **La sua chiave privata**, RSA-2048, nello stesso file.

## Decidere che cos'è ciascuno

| Trovi | Chiediti | Sostituisci con |
|---|---|---|
| RSA o ECDH che stabilisce una chiave | Per quanto i dati devono restare segreti? Il traffico registrato oggi si potrà leggere domani. | ML-KEM, spesso insieme a X25519 in TLS 1.3 |
| RSA, ECDSA o EdDSA che firma | Chi verifica la firma, e si può aggiornare? | ML-DSA |
| Un certificato | Scade prima della [scadenza](pqc-deadlines.md)? | Uno della tua autorità, quando li offrirà |
| Una chiave privata nell'artefatto | Perché è lì? | Una chiave fuori dall'artefatto |

Il [piano](../guida/post-quantum.md) lo fa per te e dice da quale versione una libreria ha il sostituto:

```sh
chark-server try wiremock-standalone-3.9.1.jar -f pqc
```

## In tutte le tue applicazioni

Con un [server](../avvio-rapido.md) i risultati restano e un comando li cerca tutti:

```sh
chark search crypto "RSA*"
chark search crypto --quantum vulnerable --type certificate
```

Vedi [Cercare tra i progetti](../guida/ricerca.md).

## Che cosa può sfuggire

Un algoritmo scelto durante l'esecuzione, da un file o da chi chiama la libreria, è riportato come `Signature chosen at run time`: guarda quei punti a mano. I [limiti](../guida/crittografia.md#limits) sono scritti, e così [quanto trova chark](../concetti/accuratezza.md#cryptography).
