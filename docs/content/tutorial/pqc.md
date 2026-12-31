---
title: "Tutorial: post-quantum migration plan for a Java app"
description: "Find the RSA and elliptic curves of a Java application, read the NIST and EU deadlines, and decide which library, key or certificate to change first."
---

# 3. Post-quantum migration

A quantum computer large enough would break RSA and elliptic curves. The authorities have set the dates by which to leave them. In this tutorial you get the plan of `shop` and decide where to begin.

## 1. Get the plan

```console
$ chark pqc shop.war --target shop
Post-quantum readiness of shop.war on 2026-12-27
  nist-ir8547: NIST IR 8547, Transition to Post-Quantum Cryptography Standards (October 2026)
  eu-pqc-roadmap: EU coordinated roadmap for post-quantum cryptography, medium risk (1.1, June 2025)

5 crypto assets used: 2 quantum-vulnerable, 0 hybrid, 0 resistant, 1 weak already, 2 unknown; first deadline 2035-12-31, deprecated after 2030-12-31
```

## 2. Read what to do

The plan groups the assets by what replaces them, and says which upgrade makes the replacement available:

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

## 3. Decide where to begin

1. **What is already weak.** MD5, SHA-1, DES and short keys are a problem today.
2. **Key exchange.** Traffic recorded now can be decrypted later. TLS 1.3 with `X25519MLKEM768` often needs only a newer platform.
3. **Libraries.** The table at the end of the plan lists the upgrades. They are worth doing also when nothing uses the new algorithms yet. `chark simulate SCAN_ID` says [what each one gives](../guida/simulazione.md).
4. **Certificates and signatures.** They depend on your authority and your clients. A certificate that expires before the deadline will be replaced anyway. [`chark trust`](../guida/fiducia.md) says who must accept the new ones first.

Then write down what only you know: which hashes protect nothing, and for how long what you encrypt must stay secret. The plan [puts first what is urgent](../guida/contesto.md).

## 4. Other rules, same scan

A supplier of the US government follows CNSA 2.0, which starts in 2027. No need to scan again:

```sh
chark report SCAN_ID -f pqc --profile cnsa2
chark report SCAN_ID -f html=plan.html --profile nist-ir8547,cnsa2   # for people
```

## 5. Do not go back

```sh
chark diff "$LAST_RELEASE" "$NEW" --fail-on crypto
```

It exits with `1` if the release adds uses of weak or quantum-vulnerable cryptography.

## Next steps

- Profiles, dates and limits: [Post-quantum readiness](../guida/post-quantum.md).
- How the algorithms are found: [Cryptography](../guida/crittografia.md).
