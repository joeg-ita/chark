---
title: "Come generare un CBOM da un jar, senza i sorgenti"
description: "Crea un CBOM CycloneDX da un jar, war o ear già compilato: un solo comando, con la classe e la riga di ogni algoritmo, i certificati e le chiavi."
---

# Generare un CBOM da un jar

Un CBOM (cryptographic bill of materials) elenca gli algoritmi, i certificati, le chiavi e i protocolli di un programma. Molti strumenti lo ricavano dal codice sorgente. chark legge le classi compilate, quindi puoi farlo anche per un jar che hai comprato o che ha compilato un altro team.

## Un comando { #one-command }

Prendi un jar pubblico, come WireMock, che contiene un piccolo server web e un keystore:

```sh
curl -O https://repo1.maven.org/maven2/org/wiremock/wiremock-standalone/3.9.1/wiremock-standalone-3.9.1.jar
chark-server try wiremock-standalone-3.9.1.jar -f cbom-json=cbom.json
```

Bastano pochi secondi e nulla esce dalla tua macchina. [Procurati il programma](../guida/prova.md), oppure usa Docker.

!!! note "Dalla prossima release"
    `try` non è nella versione 0.3.0: fino alla prossima, compilalo dai sorgenti. Con un [server](../avvio-rapido.md) il comando è `chark cbom FILE > cbom.json`.

## Che cosa contiene

Il file è in CycloneDX 1.7. Ogni algoritmo ha i punti in cui il codice lo chiede:

```json
{
  "type": "cryptographic-asset",
  "name": "RC4",
  "evidence": {
    "occurrences": [
      {
        "location": "wiremock-standalone-3.9.1.jar!/wiremock/org/apache/hc/client5/http/impl/auth/NTLMEngineImpl.class",
        "line": 612,
        "symbol": "wiremock.org.apache.hc.client5.http.impl.auth.NTLMEngineImpl.RC4",
        "additionalContext": "Cipher RC4"
      }
    ]
  },
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": {
      "primitive": "stream-cipher",
      "cryptoFunctions": ["encrypt", "decrypt"],
      "nistQuantumSecurityLevel": 0
    },
    "oid": "1.2.840.113549.3.4"
  }
}
```

Qui alcuni campi sono omessi. Il jar chiede RC4 e DES perché servono a NTLM, un vecchio modo di autenticarsi a un proxy.

Per elencare tutti gli asset con il numero di punti:

```sh
jq -r '.components[] | select(.cryptoProperties)
  | [.cryptoProperties.assetType, .name, (.evidence.occurrences // [] | length)] | @tsv' cbom.json
```

Un asset con `0` punti è offerto da una libreria, oppure appartiene a un certificato o a una chiave: non si è visto il codice chiederlo.

## Che cosa trova in un jar

- **Chiamate alle API Java**: `Cipher.getInstance`, `Signature`, `KeyPairGenerator`, `MessageDigest`, `SSLContext`, anche se il nome è in una costante o passa per una variabile della stessa classe.
- **Chiamate alle librerie**: Bouncy Castle, Tink, Nimbus, jjwt e [molte altre](../guida/crittografia.md#libraries-java-go).
- **Certificati, chiavi e keystore**: PEM, DER, PKCS #12, JKS. Mai il valore di una chiave privata.
- **Impostazioni TLS** nei file properties e YAML.
- **I jar dentro il jar**, come in un war o in un programma Spring Boot.

## Che cosa non trova

- Un nome letto da un file, o passato da chi chiama la libreria, è `Cipher chosen at run time`. Nel CBOM c'è, così sai dove guardare.
- chark legge il codice e non lo esegue: non sa quali chiamate avvengono davvero.

## Prossimi passi

- Solo RSA e curve ellittiche: [Trovare RSA in un'applicazione Java](find-rsa-java.md).
- Che cosa sostituire, ed entro quando: [Readiness post-quantum](../guida/post-quantum.md).
- Un CBOM a ogni build: [GitHub Actions](../integrazioni/github-actions.md), [GitLab CI](../integrazioni/gitlab-ci.md).
