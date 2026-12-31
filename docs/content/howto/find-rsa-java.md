---
title: "How to find RSA and ECDSA in a Java application"
description: "Find where a Java application uses RSA, ECDSA, ECDH and other algorithms that a quantum computer breaks: in the classes, the keystores and the certificates."
---

# Find RSA in a Java application

RSA, Diffie-Hellman and elliptic curves have to go, because a quantum computer breaks them. The first question is where they are.

## Why a text search is not enough

- **The dependencies are compiled.** In a class file `KeyPairGenerator`, `getInstance` and `"RSA"` are three separate entries, so the line that you would search for is not there.
- **The word is not the use.** `RSA` is also in tables of names, in comments and in tests.
- **Keys and certificates have no word at all.** An RSA key in a JKS keystore is binary.

## Scan the application

```sh
chark-server try wiremock-standalone-3.9.1.jar -f cbom-json=cbom.json
```

Give it a jar, a war, a directory or a repository. The jar of this example is [public](cbom-from-jar.md#one-command), and `try` [needs no server](../guida/prova.md).

Then ask for what a quantum computer breaks, with the place:

```console
$ jq -r '.components[]
    | select(any(.properties[]?; .name == "chark:pqc:quantum" and .value == "vulnerable"))
    | .name as $n | .evidence.occurrences[]? | "\($n): \(.location):\(.line // "")"' cbom.json
RSA: wiremock-standalone-3.9.1.jar!/com/github/tomakehurst/wiremock/http/ssl/CertificateAuthority.class:49
Tom Akehurst: wiremock-standalone-3.9.1.jar!/keystore:
RSA-2048 private key: wiremock-standalone-3.9.1.jar!/keystore:
```

Three findings, of three kinds:

1. **Code**: the class `CertificateAuthority` makes RSA keys, at line 49.
2. **A certificate**, in the keystore of the program, with the name of its owner.
3. **Its private key**, RSA-2048, in the same file.

## Decide what each one is

| You find | Ask | Replace with |
|---|---|---|
| RSA or ECDH that establishes a key | For how long must the data stay secret? Traffic recorded today can be read later. | ML-KEM, often with X25519 in TLS 1.3 |
| RSA, ECDSA or EdDSA that signs | Who checks the signature, and can they be updated? | ML-DSA |
| A certificate | Does it expire before the [deadline](pqc-deadlines.md)? | One of your authority, when it offers them |
| A private key in the artifact | Why is it there? | A key outside the artifact |

The [plan](../guida/post-quantum.md) does this for you, and says from which version a library has the replacement:

```sh
chark-server try wiremock-standalone-3.9.1.jar -f pqc
```

## In all your applications

With a [server](../avvio-rapido.md) the results stay, and one command searches all of them:

```sh
chark search crypto "RSA*"
chark search crypto --quantum vulnerable --type certificate
```

See [Searching across projects](../guida/ricerca.md).

## What can escape

An algorithm chosen at run time, from a file or by who calls the library, is reported as `Signature chosen at run time`: look at those places by hand. The [limits](../guida/crittografia.md#limits) are written down, and so is [how much chark finds](../concetti/accuratezza.md#cryptography).
