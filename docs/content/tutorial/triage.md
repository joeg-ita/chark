---
title: "Tutorial: vulnerability triage with VEX and policies"
description: "From 34 vulnerabilities to a clean gate: fix what an upgrade solves, record in VEX why one does not matter, and write the rule for the next releases."
---

# 2. Triage of the vulnerabilities

The scan of `shop` finds 34 vulnerabilities. In this tutorial you fix those that an upgrade solves, record why one does not matter, and write the rule that the next releases must respect.

## 1. Start from what is exploited

`EXPLOITED` comes from the CISA catalog, `EPSS` is the probability of an attack in the next 30 days:

```text
VULNERABILITY   SEVERITY  CVSS  EPSS    EXPLOITED  COMPONENT                            VERSION    FIXED IN
CVE-2021-44228  critical  10.0  100.0%  yes        org.apache.logging.log4j:log4j-core  2.14.1     2.15.0
CVE-2021-45046  critical  9.0   100.0%  yes        org.apache.logging.log4j:log4j-core  2.14.1     2.16.0
CVE-2025-14813  critical  9.3   0.4%    -          org.bouncycastle:bcprov-jdk18on      1.77.00.0  1.80.2
```

`FIXED IN` is the first version that solves that vulnerability only: a later one may be needed for the others.

## 2. Upgrade and compare

After upgrading log4j-core to 2.17.1 and Bouncy Castle to 1.79:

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

## 3. Say why one does not matter

CVE-2025-14813 is about the GOST 28147 cipher, which `shop` never uses. That is knowledge of people: write it in an [OpenVEX](https://openvex.dev/) document. The scan gives you the draft:

```sh
chark report $AFTER -f openvex-json > triage.json
```

Keep only the statements you have verified and complete them:

```json title="triage.json (one statement)"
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

From the next scan it stays in the reports with its reason, and no longer counts:

```text
CVE-2025-14813  critical  …  not affected: vulnerable code not in execute path
33 vulnerabilities: 3 critical, 12 high, 18 medium, 1 more that do not affect it
```

## 4. Write the rule

[`examples/policies/release.rego`](https://github.com/joeg-ita/chark/blob/master/examples/policies/release.rego) refuses critical or exploited vulnerabilities, expired certificates and missing data. Try it on a scan before saving it:

```console
$ chark policy check $BEFORE --file release.rego
deny  test: CVE-2021-44228 in log4j-core 2.14.1 is critical
deny  test: CVE-2021-44228 in log4j-core is known to be exploited
…
chark: the policies deny this scan: 6 violations
```

```sh
chark policy set release release.rego
chark scan build/shop.war --target shop --policy      # in the pipeline
```

## Next steps

- What the statements can say: [Reachability and VEX](../guida/vex.md).
- Your own rules: [Policies in Rego](../guida/policy.md).
- Next: [Post-quantum migration](pqc.md).
