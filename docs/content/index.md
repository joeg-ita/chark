---
title: "SBOM, CBOM and post-quantum scanner for compiled artifacts"
description: "Open source scanner that finds components, cryptography and vulnerabilities in jars, wheels, Go binaries and container images, and plans the post-quantum migration."
hide:
  - navigation
  - toc
---

<div class="ch-hero" markdown>

<div markdown>

<span class="ch-hero__eyebrow">sbom · cbom · vulnerabilities · post-quantum</span>

# Know what you actually ship.

<p class="ch-hero__subtitle">Components, cryptography and vulnerabilities, in one pass on the compiled artifact.</p>

<p class="ch-hero__lead">chark is an open-source scanner for jars, wars, ears, wheels, Go binaries, archives, container images and git repositories. It builds one graph that links each algorithm to the library that provides it and to that library's vulnerabilities, and tells you which upgrade enables post-quantum cryptography.</p>

<div class="ch-hero__actions">
<a class="md-button md-button--primary" href="avvio-rapido/">Quick start →</a>
<a class="md-button" href="guida/prova/">Try it in one command</a>
<a class="md-button" href="concetti/panoramica/">How it works</a>
</div>

</div>

<div class="ch-terminal">
<div class="ch-terminal__bar"><i></i><i></i><i></i><span>~/shop — chark</span></div>
<pre><code><span class="p">$</span> chark scan shop.war --fail-on critical
<span class="dim">VULNERABILITY   SEVERITY  COMPONENT       FIXED IN</span>
CVE-2021-44228  <span class="v">critical</span>  log4j-core      2.15.0
CVE-2026-8763   <span class="v">critical</span>  bcprov-jdk18on  1.85

cryptography: 3 algorithms, 3 protocols, 1 certificates
post-quantum: 2 of these must be migrated
34 vulnerabilities: 4 critical, 12 high, 18 medium
<span class="dim">4 components in shop.war · 7078 files, 4 archives · 0.4s</span>
<span class="p">$</span> chark diff $OLD $NEW --fail-on high
<span class="ok">✔ exit 0</span>  <span class="dim">9 resolved, nothing new</span></code></pre>
</div>

</div>

<div class="ch-stats">
<div class="ch-stat"><b>Compiled</b><span>what runs, not only what is declared</span></div>
<div class="ch-stat"><b>Linked</b><span>component · algorithm · cve</span></div>
<div class="ch-stat"><b>Offline</b><span>no scan sends your components to a service</span></div>
<div class="ch-stat"><b>Honest</b><span>what was not checked is said</span></div>
</div>

chark is made of an API server, `chark-server`, that runs the scans and manages projects, users and credentials, and of a small client, `chark`, that sends the artifact and writes the reports.

```sh
chark scan shop.war -f cyclonedx-json=bom.json -f sarif=chark.sarif --policy
```

## From the inventory to the migration

A list of algorithms does not say what to change, nor in which order. chark answers the questions that come next:

<div class="grid cards" markdown>

-   :material-test-tube:{ .lg .middle } **What if I upgrade?**

    ---

    `chark simulate` says which vulnerabilities go away with other versions, which come, and which steps of the post-quantum plan become possible. Without versions it proposes the lowest ones that are enough.

    [:octicons-arrow-right-24: Simulating upgrades](guida/simulazione.md)

-   :material-graph-outline:{ .lg .middle } **Who breaks if I change this key?**

    ---

    `chark trust` joins the certificates and the keys of all your applications: who shares a private key, who relies on whom, and in which order to replace them.

    [:octicons-arrow-right-24: Who trusts whom](guida/fiducia.md)

-   :material-timer-sand:{ .lg .middle } **What is urgent?**

    ---

    Say once that an MD5 only names files, or that some data must stay secret for 15 years: the plan begins with what is late already. The verdicts do not change, and every statement expires.

    [:octicons-arrow-right-24: What cryptography protects](guida/contesto.md)

-   :material-magnify:{ .lg .middle } **Where do we use RSA?**

    ---

    One search across all the projects, by algorithm, by library, or by the fingerprint of a key or a certificate.

    [:octicons-arrow-right-24: Searching across projects](guida/ricerca.md#crypto)

</div>

## What it offers

<div class="grid cards" markdown>

-   :material-package-variant-closed:{ .lg .middle } **SBOM of the artifact**

    ---

    Archives nested at any depth, shaded and relocated jars, Go and Rust binaries, wheels and lock files of the ten most used languages. Every component says where it is, how it was identified and with what confidence.

    [:octicons-arrow-right-24: What can be scanned](guida/scansioni.md)

-   :material-docker:{ .lg .middle } **Container images**

    ---

    From a registry or an archive: the packages of Debian, Alpine, Red Hat and others with the advisories of their distribution, together with the application inside.

    [:octicons-arrow-right-24: Container images](guida/scansioni.md#images)

-   :material-key-chain-variant:{ .lg .middle } **CBOM from code and binaries**

    ---

    Algorithms asked by compiled Java classes and by source code in twelve languages, linked in Go binaries or set in the configuration of nginx, OpenSSH and others, with certificates, keys and keystores.

    [:octicons-arrow-right-24: Cryptography](guida/crittografia.md)

-   :material-atom:{ .lg .middle } **Post-quantum plan**

    ---

    NIST, EU, BSI and CNSA 2.0 deadlines for each asset, what replaces it, and the library upgrade or platform that offers the replacement.

    [:octicons-arrow-right-24: Post-quantum readiness](guida/post-quantum.md)

-   :material-bug-check-outline:{ .lg .middle } **Vulnerabilities**

    ---

    OSV, CISA KEV, EPSS, NVD and EUVD copied into your database and merged by alias. A scan as of a past date answers "what did we know that day?".

    [:octicons-arrow-right-24: Vulnerabilities](guida/vulnerabilita.md)

-   :material-target:{ .lg .middle } **Reachability and VEX**

    ---

    If the linker left the vulnerable functions out of a Go binary, the component is not affected, with the reason. What people know goes in OpenVEX documents.

    [:octicons-arrow-right-24: Reachability and VEX](guida/vex.md)

-   :material-source-branch-check:{ .lg .middle } **Policies in Rego**

    ---

    Rules for each project decide when a scan is acceptable. A policy that fails is an error, never an approval.

    [:octicons-arrow-right-24: Policies](guida/policy.md)

-   :material-compare-horizontal:{ .lg .middle } **Comparison of releases**

    ---

    New components, new vulnerabilities and why they are new, cryptographic regressions. The gate can look only at what changed.

    [:octicons-arrow-right-24: Comparing scans](guida/confronto.md)

-   :material-account-group-outline:{ .lg .middle } **Projects and roles**

    ---

    Several repositories and artifacts in a project, API keys bound to one project, passwords, OIDC or LDAP for people, with roles by group, an append-only audit log.

    [:octicons-arrow-right-24: Projects, roles and keys](guida/progetti.md)

-   :material-puzzle-outline:{ .lg .middle } **Plugins**

    ---

    Every ecosystem, detector and format is a plugin. Yours can be a separate program over gRPC, with the same code.

    [:octicons-arrow-right-24: Plugins](plugins/index.md)

</div>

## The path of a scan

```mermaid
flowchart LR
    A["Artifact<br/>file · directory · git URL"] --> S["chark-server<br/>queue and workers"]
    S --> W["One visit<br/>nested archives included"]
    W --> G[("Graph<br/>components · cryptography")]
    DB[("Local copy<br/>OSV · KEV · EPSS · NVD · EUVD")] --> M["Matching"]
    G --> M --> AN["Reachability · VEX · PQC"]
    AN --> R["Reports<br/>CycloneDX · SPDX · SARIF · HTML"]
    AN --> P{"Gates<br/>--fail-on · policies"}
```

## Where to start

<div class="grid cards" markdown>

-   :material-play-circle-outline:{ .lg .middle } **[Try it without installing](guida/prova.md)**

    ---

    One command on a file, a repository or an image, without a database or an account.

-   :material-rocket-launch-outline:{ .lg .middle } **[Quick start](avvio-rapido.md)**

    ---

    Server, first project and first scan on your machine.

-   :material-school-outline:{ .lg .middle } **[Tutorials](tutorial/ci.md)**

    ---

    The same application in the pipeline, through the triage, up to its migration plan.

-   :material-lightbulb-on-outline:{ .lg .middle } **[Concepts](concetti/panoramica.md)**

    ---

    What chark is and is not, the graph, and how to read its results.

-   :material-server-network:{ .lg .middle } **[Operations](operazioni/installazione.md)**

    ---

    Installation, vulnerability data, metrics, backup and security.

</div>
