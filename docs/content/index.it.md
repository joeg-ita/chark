---
title: "Scanner SBOM, CBOM e post-quantum per artefatti compilati"
description: "Scanner open source che trova componenti, crittografia e vulnerabilità in jar, wheel, binari Go e immagini container, e pianifica la migrazione post-quantum."
hide:
  - navigation
  - toc
---

<div class="ch-hero" markdown>

<div markdown>

<span class="ch-hero__eyebrow">sbom · cbom · vulnerabilità · post-quantum</span>

# Sai cosa stai rilasciando davvero.

<p class="ch-hero__subtitle">Componenti, crittografia e vulnerabilità, in una sola passata sull'artefatto compilato.</p>

<p class="ch-hero__lead">chark è uno scanner open source per jar, war, ear, wheel, binari Go, archivi, immagini container e repository git. Costruisce un solo grafo che collega ogni algoritmo alla libreria che lo fornisce e alle vulnerabilità di quella libreria, e dice quale aggiornamento abilita la crittografia post-quantum.</p>

<div class="ch-hero__actions">
<a class="md-button md-button--primary" href="avvio-rapido/">Avvio rapido →</a>
<a class="md-button" href="guida/prova/">Provalo con un comando</a>
<a class="md-button" href="concetti/panoramica/">Come funziona</a>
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
<span class="ok">✔ exit 0</span>  <span class="dim">9 risolte, nessuna nuova</span></code></pre>
</div>

</div>

<div class="ch-stats">
<div class="ch-stat"><b>Compilato</b><span>ciò che gira, non solo ciò che è dichiarato</span></div>
<div class="ch-stat"><b>Collegato</b><span>componente · algoritmo · cve</span></div>
<div class="ch-stat"><b>Offline</b><span>nessuna scansione invia i tuoi componenti a un servizio</span></div>
<div class="ch-stat"><b>Onesto</b><span>ciò che non è stato verificato è detto</span></div>
</div>

chark è composto da un server API, `chark-server`, che esegue le scansioni e gestisce progetti, utenti e credenziali, e da un piccolo client, `chark`, che invia l'artefatto e scrive i report.

```sh
chark scan shop.war -f cyclonedx-json=bom.json -f sarif=chark.sarif --policy
```

## Dall'inventario alla migrazione

Un elenco di algoritmi non dice che cosa cambiare, né in quale ordine. chark risponde alle domande che vengono dopo:

<div class="grid cards" markdown>

-   :material-test-tube:{ .lg .middle } **E se aggiorno?**

    ---

    `chark simulate` dice quali vulnerabilità spariscono con altre versioni, quali arrivano e quali passi del piano post-quantum diventano possibili. Senza versioni propone le più basse che bastano.

    [:octicons-arrow-right-24: Simulare gli aggiornamenti](guida/simulazione.md)

-   :material-graph-outline:{ .lg .middle } **Chi si rompe se cambio questa chiave?**

    ---

    `chark trust` unisce i certificati e le chiavi di tutte le tue applicazioni: chi condivide una chiave privata, chi si fida di chi e in quale ordine sostituirle.

    [:octicons-arrow-right-24: Chi si fida di chi](guida/fiducia.md)

-   :material-timer-sand:{ .lg .middle } **Che cosa è urgente?**

    ---

    Di' una volta che un MD5 dà solo il nome ai file, o che certi dati devono restare segreti per 15 anni: il piano comincia da ciò che è già in ritardo. I verdetti non cambiano, e ogni dichiarazione scade.

    [:octicons-arrow-right-24: Che cosa protegge la crittografia](guida/contesto.md)

-   :material-magnify:{ .lg .middle } **Dove usiamo RSA?**

    ---

    Una sola ricerca in tutti i progetti, per algoritmo, per libreria o per impronta di una chiave o di un certificato.

    [:octicons-arrow-right-24: Cercare tra i progetti](guida/ricerca.md#crypto)

</div>

## Cosa offre

<div class="grid cards" markdown>

-   :material-package-variant-closed:{ .lg .middle } **SBOM dell'artefatto**

    ---

    Archivi annidati a ogni profondità, jar shaded e rilocati, binari Go e Rust, wheel e lock file dei dieci linguaggi più usati. Ogni componente dice dove si trova, come è stato identificato e con quale confidenza.

    [:octicons-arrow-right-24: Cosa si può scansionare](guida/scansioni.md)

-   :material-docker:{ .lg .middle } **Immagini container**

    ---

    Da un registro o da un archivio: i pacchetti di Debian, Alpine, Red Hat e altri con gli avvisi della loro distribuzione, insieme all'applicazione che c'è dentro.

    [:octicons-arrow-right-24: Immagini container](guida/scansioni.md#images)

-   :material-key-chain-variant:{ .lg .middle } **CBOM da codice e binari**

    ---

    Gli algoritmi chiesti dalle classi Java compilate e dal codice sorgente in dodici linguaggi, collegati nei binari Go o impostati nella configurazione di nginx, OpenSSH e altri, con certificati, chiavi e keystore.

    [:octicons-arrow-right-24: Crittografia](guida/crittografia.md)

-   :material-atom:{ .lg .middle } **Piano post-quantum**

    ---

    Le scadenze di NIST, UE, BSI e CNSA 2.0 per ogni asset, cosa lo sostituisce, e l'aggiornamento di libreria o la piattaforma che offre il sostituto.

    [:octicons-arrow-right-24: Readiness post-quantum](guida/post-quantum.md)

-   :material-bug-check-outline:{ .lg .middle } **Vulnerabilità**

    ---

    OSV, CISA KEV, EPSS, NVD ed EUVD copiati nel tuo database e uniti per alias. Una scansione a una data passata risponde a "cosa sapevamo quel giorno?".

    [:octicons-arrow-right-24: Vulnerabilità](guida/vulnerabilita.md)

-   :material-target:{ .lg .middle } **Reachability e VEX**

    ---

    Se il linker ha lasciato fuori da un binario Go le funzioni vulnerabili, il componente non è affetto, con il motivo. Ciò che sanno le persone va in documenti OpenVEX.

    [:octicons-arrow-right-24: Reachability e VEX](guida/vex.md)

-   :material-source-branch-check:{ .lg .middle } **Policy in Rego**

    ---

    Le regole di ogni progetto decidono quando una scansione è accettabile. Una policy che fallisce è un errore, mai un'approvazione.

    [:octicons-arrow-right-24: Policy](guida/policy.md)

-   :material-compare-horizontal:{ .lg .middle } **Confronto tra release**

    ---

    Componenti nuovi, vulnerabilità nuove e perché lo sono, regressioni crittografiche. Il gate può guardare solo ciò che è cambiato.

    [:octicons-arrow-right-24: Confrontare le scansioni](guida/confronto.md)

-   :material-account-group-outline:{ .lg .middle } **Progetti e ruoli**

    ---

    Più repository e artefatti in un progetto, API key legate a un solo progetto, password, OIDC o LDAP per le persone, con ruoli per gruppo, audit in sola aggiunta.

    [:octicons-arrow-right-24: Progetti, ruoli e chiavi](guida/progetti.md)

-   :material-puzzle-outline:{ .lg .middle } **Plugin**

    ---

    Ogni ecosistema, detector e formato è un plugin. Il tuo può essere un programma separato via gRPC, con lo stesso codice.

    [:octicons-arrow-right-24: Plugin](plugins/index.md)

</div>

## Il percorso di una scansione

```mermaid
flowchart LR
    A["Artefatto<br/>file · directory · URL git"] --> S["chark-server<br/>coda e worker"]
    S --> W["Una sola visita<br/>archivi annidati compresi"]
    W --> G[("Grafo<br/>componenti · crittografia")]
    DB[("Copia locale<br/>OSV · KEV · EPSS · NVD · EUVD")] --> M["Confronto"]
    G --> M --> AN["Reachability · VEX · PQC"]
    AN --> R["Report<br/>CycloneDX · SPDX · SARIF · HTML"]
    AN --> P{"Gate<br/>--fail-on · policy"}
```

## Da dove iniziare

<div class="grid cards" markdown>

-   :material-play-circle-outline:{ .lg .middle } **[Provarlo senza installare](guida/prova.md)**

    ---

    Un comando su un file, un repository o un'immagine, senza database né account.

-   :material-rocket-launch-outline:{ .lg .middle } **[Avvio rapido](avvio-rapido.md)**

    ---

    Server, primo progetto e prima scansione sulla tua macchina.

-   :material-school-outline:{ .lg .middle } **[Tutorial](tutorial/ci.md)**

    ---

    La stessa applicazione nella pipeline, attraverso il triage, fino al suo piano di migrazione.

-   :material-lightbulb-on-outline:{ .lg .middle } **[Concetti](concetti/panoramica.md)**

    ---

    Cosa è e cosa non è chark, il grafo, e come leggere i risultati.

-   :material-server-network:{ .lg .middle } **[Operazioni](operazioni/installazione.md)**

    ---

    Installazione, dati sulle vulnerabilità, metriche, backup e sicurezza.

</div>
