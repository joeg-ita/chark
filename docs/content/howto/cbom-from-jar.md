---
title: "How to generate a CBOM from a jar, without the source"
description: "Make a CycloneDX CBOM from a jar, war or ear that is already compiled: one command, with the class and the line of each algorithm, certificate and key."
---

# Generate a CBOM from a jar

A CBOM (cryptographic bill of materials) lists the algorithms, certificates, keys and protocols of a program. Many tools make it from the source code. chark reads the compiled classes, so you can do it for a jar that you bought, or that another team built.

## One command { #one-command }

Take a public jar, such as WireMock, that has a small web server and a keystore inside:

```sh
curl -O https://repo1.maven.org/maven2/org/wiremock/wiremock-standalone/3.9.1/wiremock-standalone-3.9.1.jar
chark-server try wiremock-standalone-3.9.1.jar -f cbom-json=cbom.json
```

It takes a few seconds, and nothing leaves your machine. [Get the program](../guida/prova.md), or use Docker.

!!! note "From the next release"
    `try` is not in version 0.3.0: until the next one, build it from the sources. With a [server](../avvio-rapido.md) the command is `chark cbom FILE > cbom.json`.

## What is inside

The file is CycloneDX 1.7. Each algorithm has the places where the code asks for it:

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

Here some fields are left out. The jar asks for RC4 and DES because NTLM, an old way to log in to a proxy, needs them.

List every asset with the number of places:

```sh
jq -r '.components[] | select(.cryptoProperties)
  | [.cryptoProperties.assetType, .name, (.evidence.occurrences // [] | length)] | @tsv' cbom.json
```

An asset with `0` places is offered by a library, or belongs to a certificate or a key: the code was not seen asking for it.

## What it finds in a jar

- **Calls to the Java API**: `Cipher.getInstance`, `Signature`, `KeyPairGenerator`, `MessageDigest`, `SSLContext`, also when the name is in a constant or goes through a variable of the same class.
- **Calls to the libraries**: Bouncy Castle, Tink, Nimbus, jjwt and [many others](../guida/crittografia.md#libraries-java-go).
- **Certificates, keys and keystores**: PEM, DER, PKCS #12, JKS. Never the value of a private key.
- **TLS settings** in properties and YAML files.
- **The jars inside the jar**, as in a war or in a Spring Boot program.

## What it does not find

- A name read from a file, or given by who calls the library, is `Cipher chosen at run time`. It is in the CBOM, so that you know where to look.
- chark reads the code and does not run it: it does not know which calls really happen.

## Next steps

- Only RSA and elliptic curves: [Find RSA in a Java application](find-rsa-java.md).
- What to replace, and by when: [Post-quantum readiness](../guida/post-quantum.md).
- A CBOM at every build: [GitHub Actions](../integrazioni/github-actions.md), [GitLab CI](../integrazioni/gitlab-ci.md).
