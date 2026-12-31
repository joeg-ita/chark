---
title: "Tutorial: triage delle vulnerabilità con VEX e policy"
description: "Da 34 vulnerabilità a un gate pulito: correggi ciò che un aggiornamento risolve, scrivi in VEX perché una non conta e la regola per le prossime release."
---

# 2. Triage delle vulnerabilità

La scansione di `shop` trova 34 vulnerabilità. In questo tutorial correggi quelle che un aggiornamento risolve, registri perché una non conta e scrivi la regola che le prossime release devono rispettare.

## 1. Partire da ciò che è sfruttato

`EXPLOITED` viene dal catalogo CISA, `EPSS` è la probabilità di un attacco nei prossimi 30 giorni:

```text
VULNERABILITY   SEVERITY  CVSS  EPSS    EXPLOITED  COMPONENT                            VERSION    FIXED IN
CVE-2021-44228  critical  10.0  100.0%  yes        org.apache.logging.log4j:log4j-core  2.14.1     2.15.0
CVE-2021-45046  critical  9.0   100.0%  yes        org.apache.logging.log4j:log4j-core  2.14.1     2.16.0
CVE-2025-14813  critical  9.3   0.4%    -          org.bouncycastle:bcprov-jdk18on      1.77.00.0  1.80.2
```

`FIXED IN` è la prima versione che risolve solo quella vulnerabilità: per le altre può servirne una successiva.

## 2. Aggiornare e confrontare

Dopo aver portato log4j-core alla 2.17.1 e Bouncy Castle alla 1.79:

```console
$ chark diff $BEFORE $AFTER
CHANGE   COMPONENT                            ECOSYSTEM  FROM       TO
changed  org.apache.logging.log4j:log4j-core  maven      2.14.1     2.17.1
changed  org.bouncycastle:bcprov-jdk18on      maven      1.77.00.0  1.79

CHANGE    VULNERABILITY   SEVERITY  EXPLOITED  COMPONENT                            VERSION    FIXED IN  CAUSE
resolved  CVE-2021-44228  critical  yes        org.apache.logging.log4j:log4j-core  2.14.1     2.15.0    components
resolved  CVE-2021-45046  critical  yes        org.apache.logging.log4j:log4j-core  2.14.1     2.16.0    components
…
cryptography: no changes
```

## 3. Dire perché una non conta

CVE-2025-14813 riguarda il cifrario GOST 28147, che `shop` non usa mai. È una cosa che sanno le persone: si scrive in un documento [OpenVEX](https://openvex.dev/). La scansione ti dà la bozza:

```sh
chark report $AFTER -f openvex-json > triage.json
```

Tieni solo le dichiarazioni che hai verificato e completale:

```json title="triage.json (una dichiarazione)"
{
  "vulnerability": {"name": "CVE-2025-14813"},
  "products": [{
    "@id": "pkg:generic/shop.war",
    "subcomponents": [{"@id": "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.79"}]
  }],
  "status": "not_affected",
  "justification": "vulnerable_code_not_in_execute_path",
  "impact_statement": "GOST 28147 is never used"
}
```

```console
$ chark vex set triage triage.json
document triage saved with 1 statements: they apply to the next scans
```

Dalla scansione successiva resta nei report con il suo motivo, e non conta più:

```text
CVE-2025-14813  critical  …  not affected: vulnerable code not in execute path
33 vulnerabilities: 3 critical, 12 high, 18 medium, 1 more that do not affect it
```

## 4. Scrivere la regola

[`examples/policies/release.rego`](https://github.com/joeg-ita/chark/blob/master/examples/policies/release.rego) rifiuta vulnerabilità critiche o sfruttate, certificati scaduti e dati mancanti. Provala su una scansione prima di salvarla:

```console
$ chark policy check $BEFORE --file release.rego
deny  test: CVE-2021-44228 in log4j-core 2.14.1 is critical
deny  test: CVE-2021-44228 in log4j-core is known to be exploited
…
chark: the policies deny this scan: 6 violations
```

```sh
chark policy set release release.rego
chark scan build/shop.war --target shop --policy      # nella pipeline
```

## Passi successivi

- Cosa possono dire le dichiarazioni: [Reachability e VEX](../guida/vex.md).
- Le tue regole: [Policy in Rego](../guida/policy.md).
- Poi: [Migrazione post-quantum](pqc.md).
