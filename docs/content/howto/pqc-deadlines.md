---
title: "Post-quantum deadlines: NIST IR 8547, CNSA 2.0, EU, BSI"
description: "When RSA and elliptic curves must be replaced: the dates of NIST IR 8547, CNSA 2.0, the EU roadmap, BSI TR-02102 and Chrome in one table, with the sources."
---

# Post-quantum deadlines

Until when RSA, Diffie-Hellman and elliptic curves are allowed depends on who sets the rules for you. These are the dates in force on 31 December 2026.

| Who | Key establishment | Signatures |
|---|---|---|
| [NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547), October 2026 | Deprecated after 2030, disallowed after 2035 | The same |
| US federal agencies (OMB M-26-15), for high value assets and high impact systems | By 31 December 2030 | By 31 December 2031 |
| [NSA CNSA 2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF), US national security systems | New purchases from 1 January 2027, everything by the end of 2031 | The same |
| [EU roadmap](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography), high risk | By the end of 2030 | The same |
| EU roadmap, medium risk | By the end of 2035 | The same |
| [BSI TR-02102-1](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf), Germany | Not alone after 2031 | Not alone after 2035; DSA not after 2029 |
| [Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/), public web sites | – | No authority with an ECDSA P-256 key from 15 March 2027 |

!!! warning "A reading, not legal advice"
    Read the documents before you decide. The one of the NSA could not be downloaded here: its row comes from extracts and from secondary sources, that agree.

## What people get wrong

- **A longer key does not buy time.** For NIST, RSA-4096 and P-384 end with RSA-2048. The draft of 2024 let the stronger ones skip the first date; the final document does not.
- **"Deprecated" is not "disallowed".** After 2030 the use is a risk that somebody has to accept, after 2035 it is out.
- **CNSA 2.0 wants the largest parameters**: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384 or SHA-512. ML-KEM-768 is good for NIST, not for CNSA.
- **The old dates of CNSA 2.0**, by category of product and up to 2033, are no longer in force.
- **For the EU the risk is of the data**: if they must stay secret for ten years or more, the date is 2030.
- **Chrome speaks of public authorities.** Those of a private network that you trust locally are not touched.

## Which date comes first for you

For encryption the date that counts is often earlier than that of the rules. Who records your traffic today can read it when a quantum computer exists. If the data must stay secret until 2040, changing in 2035 is late.

So, in this order:

1. The exchange of keys, starting from the data that stay secret longest.
2. The signatures that are hard to change: firmware, and roots of trust in hardware.
3. The other signatures and the certificates.

## See the dates on your own software

chark finds the algorithms in an artifact, and writes next to each one the date of the rules that you choose:

```console
$ chark-server try wiremock-standalone-3.9.1.jar -f pqc --profile nist-ir8547,cnsa2,eu-pqc-high-risk
ASSET                 QUANTUM     NIST-IR8547                                   CNSA2                                         EU-PQC-HIGH-RISK
MD5                   weak        disallowed                                    deprecated after 2026-12-31, ends 2031-12-31  -
RSA                   vulnerable  deprecated after 2030-12-31, ends 2035-12-31  deprecated after 2026-12-31, ends 2031-12-31  allowed until 2030-12-31
RSA-2048 private key  vulnerable  deprecated after 2030-12-31, ends 2035-12-31  deprecated after 2026-12-31, ends 2031-12-31  allowed until 2030-12-31
```

Here only three rows are shown. The jar is [public](cbom-from-jar.md#one-command), and there is a profile for each row of the table above but those of the federal agencies and of Chrome.

## Next steps

- [Post-quantum readiness](../guida/post-quantum.md): the profiles, and how to write yours.
- [What cryptography protects](../guida/contesto.md): say for how long the data must stay secret, and the plan puts first what is late.
- [Find RSA in a Java application](find-rsa-java.md).
