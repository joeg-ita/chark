# chark: analisi di mercato

Stato a dicembre 2026. Le fonti sono in fondo: molte sono blog di vendor o rassegne secondarie, quindi date e funzionalità dei singoli strumenti vanno riverificate sulla loro documentazione prima di citarle all'esterno.

## 1. Contesto: perché adesso

| Spinta | Cosa comporta per uno scanner |
|---|---|
| **NIST IR 8547 (finale, ottobre 2026)**: crittografia a chiave pubblica vulnerabile al quantum *deprecata dopo il 2030, vietata dopo il 2035*. Il documento finale (tabelle 2 e 4) dà le stesse date a tutte le dimensioni da 112 bit in su, quindi anche a RSA-3072, P-256 e P-384 | Serve un inventario degli algoritmi a chiave pubblica e della *data* in cui ciascuno diventa non conforme, con regole aggiornabili |
| **Roadmap UE PQC (NIS Cooperation Group v1.1)**: casi d'uso ad alto rischio migrati entro il 2030, rischio medio entro il 2035 | Il rischio dipende dal contesto (durata di vita dei dati, esposizione), non solo dall'algoritmo |
| **CNSA 2.0 (NSA)**: le scadenze per categoria del 2022 (fino al 2033) sono state sostituite dalla FAQ 2.1, confermata dalla 2.2 di ottobre 2026: nuovi acquisti dal 01/01/2027, apparati non aggiornabili fuori entro il 31/12/2030, uso obbligatorio entro il 31/12/2031 | Serve un profilo con regole proprie sui parametri (solo ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512) |
| **EU Cyber Resilience Act**: segnalazione delle vulnerabilità sfruttate in 24, 72 ore e 14 giorni dall'11/09/2026; SBOM obbligatoria dall'11/12/2027 | SBOM accurate e tempi brevi per rispondere a "siamo esposti?" |
| **Crisi delle fonti di vulnerabilità**: nel 2026 l'NVD arricchisce solo i CVE in KEV, il software federale e il software critico; circa il 79% dei CVE 2026 era in "Awaiting Analysis" ad agosto; ENISA è diventata TL-Root CVE e gestisce l'EUVD | Basarsi sui CPE dell'NVD non basta più: servono più fonti (OSV, GHSA, EUVD, feed delle distro) unite e deduplicate |
| **CycloneDX 1.7 (ECMA-424 2ª ed.)**: CBOM con famiglie di algoritmi e curve tipizzate | Formato standard per la CBOM, già letto da Dependency-Track 4.13 |

## 2. Cosa offre il mercato

### 2.1 SCA, SBOM e vulnerabilità (open source)

| Strumento | Punti forti | Lacune rilevanti per chark |
|---|---|---|
| **Trivy** (Aqua) | All-in-one: immagini, filesystem, repo, K8s, IaC, segreti, licenze, SBOM | Nessuna CBOM e nessuna analisi PQC; reachability assente o debole |
| **Syft + Grype** (Anchore) | Separazione netta tra SBOM e matching; filtro OpenVEX; EPSS e KEV | Nessuna CBOM; jar shaded e vendored senza metadati spesso non rilevati |
| **OSV-Scanner / OSV-SCALIBR** (Google) | Database OSV preciso sui lockfile; SCALIBR è una *libreria* Go con estrattori a plugin; remediation guidata per npm e Maven | Scansione crypto assente; reachability solo per Go (via govulncheck) |
| **cdxgen** (OWASP) | Poliglotta, CycloneDX nativo, genera anche una CBOM per Java e Python | La CBOM è sui sorgenti, non sui binari; non classifica la PQC né dà un piano di migrazione |
| **Dependency-Track** | Piattaforma che legge SBOM e CBOM e le monitora nel tempo | Non scansiona: dipende da chi produce i BOM |
| **govulncheck** | Reachability reale sul call graph Go, anche su binari | Solo Go |

### 2.2 CBOM e discovery crittografica

| Strumento | Punti forti | Lacune |
|---|---|---|
| **IBM CBOMkit / sonar-cryptography** | Riferimento open per la CBOM (Java e Python), a regole | Solo sorgenti, pochi linguaggi, nessun legame con le vulnerabilità |
| **OQS Scanner (open-quantum-secure)** | Oltre 14 linguaggi, CBOM CycloneDX 1.7, CNSA 2.0, binari (JAR, Go, wheel, ELF, PE, Mach-O, .NET) | Progetto giovane e non verificato; nessuna SCA o vulnerabilità |
| **cnsa-scan, cnsa2scan, cbom-scanner, pqc-inventory, sqan** | Gate per la CI, valutazione A–F, TLS e SSH dal vivo | Quasi tutti partiti tra fine 2026 e dicembre 2026; per lo più sorgenti, pattern o rete |
| **Commerciali**: SandboxAQ AQtive Guard, IBM Quantum Safe Explorer / Guardium, Keyfactor AgileSec, JFrog Xray Advanced | Discovery su larga scala (rete, host, codice), blast radius, workflow di remediation | Costo, lock-in, formati spesso proprietari; separati dalla SCA |

### 2.3 Sintesi

Il mercato è diviso in due mondi che non si parlano:

1. **SCA** (Trivy, Grype, OSV): sanno *quali componenti* ci sono e *quali CVE* li riguardano, ma ignorano la crittografia.
2. **CBOM/PQC** (CBOMkit, i nuovi scanner CNSA): sanno *quali algoritmi* compaiono, quasi sempre nei sorgenti, ma non li legano ai componenti, alle versioni o alle vulnerabilità, e non dicono *come* migrare.

Nessuno strumento open, tra quelli trovati, produce in una sola passata e su un artefatto compilato SBOM, CBOM e vulnerabilità collegate tra loro.

## 3. Dove chark può distinguersi

In ordine di valore stimato. **[core]** = va nella prima versione, **[poi]** = roadmap.

### A. Un solo grafo: componente → crypto asset → vulnerabilità [core]
Una scansione produce un modello unico in cui ogni crypto asset (algoritmo, chiave, certificato, protocollo) è collegato al componente che lo fornisce o lo usa (`dependsOn`/`provides` CycloneDX), e le vulnerabilità sono collegate a entrambi. Da qui escono SBOM, CBOM, VEX e report: sono *viste* dello stesso grafo, quindi coerenti tra loro.

### B. Discovery crittografica sugli artefatti compilati, a più livelli [core]
La maggior parte degli strumenti cerca pattern nei sorgenti. chark lavora soprattutto sul binario che va in produzione, coerente con la filosofia di manent (l'artefatto immutabile):

| Livello | Esempi |
|---|---|
| Libreria nota | BouncyCastle, OpenSSL, libsodium, wolfSSL, Tink, `golang.org/x/crypto`, `cryptography`, `pycryptodome`, liboqs, con le *capacità per versione* |
| API e simboli | Bytecode Java: costanti `Cipher.getInstance("RSA/ECB/PKCS1Padding")`, `KeyPairGenerator`, `Signature`; Go: simboli `crypto/rsa.*`, `crypto/mlkem.*` dai binari; ELF e PE: import `EVP_*`, `RSA_*` |
| Costanti | S-box AES, parametri di curva, OID ASN.1 (anche nei binari stripped) |
| Configurazione | `java.security`, `openssl.cnf`, Spring `server.ssl.*`, Nginx/Apache, `sshd_config`, TLS di Go nella configurazione |
| Materiale | Certificati, chiavi, keystore JKS/PKCS12 nell'artefatto: algoritmo, dimensione, scadenza, catena, chiavi private incluse per errore |

### C. Readiness PQC che dice *cosa fare*, non solo *cosa c'è* [core]
- **Policy versionate e aggiornabili** come dati: NIST IR 8547, CNSA 2.0 per categoria, roadmap UE, BSI TR-02102, ANSSI. Ogni asset riceve stato e data limite ("RSA-2048 firma: deprecato 2030, vietato 2035").
- **Crypto-agility per dipendenza**: "BouncyCastle 1.70 → 1.79 abilita ML-KEM/ML-DSA", "OpenSSL 3.0 → 3.5 abilita X25519MLKEM768", "Go 1.24+ ha `crypto/mlkem`". Questo è il dato che manca a tutti: trasforma l'inventario in un piano di migrazione eseguibile.
- **Riconoscimento dell'ibrido e del PQC già presente** (ML-KEM, ML-DSA, SLH-DSA, gruppi ibridi TLS), così il report mostra anche i progressi.
- **Priorità secondo Mosca**: durata di vita del dato × esposizione (rete e firma rispetto a un uso locale) × facilità di sostituzione, con parametri forniti dall'utente per applicazione.

### D. Vulnerabilità indipendenti dall'NVD [core]
- Fonti multiple a plugin: **OSV** (che include GHSA, Go vulndb, PyPA, RustSec e altri), **EUVD**, NVD, **CISA KEV**, **EPSS**, feed delle distro. Unione e deduplica per alias (CVE, GHSA, EUVD-ID).
- **Database offline in snapshot firmato** (air-gapped, ambienti bancari e PA), scaricabile e verificabile.
- **Scansione "as-of"**: rivalutare una SBOM vecchia sul DB di una certa data, utile per audit e CRA ("cosa sapevamo il giorno X?").
- **Vulnerabilità crittografiche** evidenziate e incrociate con la CBOM (CWE-326/327/328/330/295/757): "questo CVE riguarda un algoritmo che usi davvero".

### E. Reachability e VEX automatici [core per Go, poi per Java]
- Go: simboli vulnerabili (dati OSV `ecosystem_specific.imports`) confrontati con la tabella dei simboli del binario, come govulncheck in modalità binaria.
- Java: grafo delle classi referenziate dal bytecode dell'applicazione verso le classi vulnerabili (livello classe, poi metodo).
- Output **OpenVEX, CycloneDX VEX, CSAF 2.0 VEX** con giustificazione (`vulnerable_code_not_in_execute_path`) e prove allegate.

### F. Artefatti difficili [core]
EAR, WAR e fat-jar Spring Boot annidati; jar **shaded e relocated** senza `pom.properties`, identificati per fingerprint dei class file; binari Go con `buildinfo`; wheel ed egg; immagini OCI e tarball; `vendor/` e librerie native dentro i jar (`.so`/`.dll` in JNI).

### G. Integrazione e governance [core / poi]
- **Gate in CI** con policy-as-code (Rego, come in manent, o CEL): severità, KEV, scadenza PQC, certificati in scadenza.
- **Diff tra release** (`chark diff`): nuove dipendenze, nuovi CVE, *regressioni crittografiche* (è comparso SHA-1, un RSA-1024).
- Report **SARIF 2.1** (GitHub/GitLab), HTML e PDF per i non tecnici, JSON nativo, e una vista **CRA** (componenti, vulnerabilità sfruttate, stato VEX). [poi]
- **SBOM firmate** e attestazioni in-toto/Sigstore. [poi]
- Integrazione naturale con **manent**: step `inspect`/`qa` che rifiuta il deploy di un artefatto non conforme. [poi]

## 4. Cosa *non* fare (almeno all'inizio)

- Scansione di rete e TLS dal vivo: c'è già un'offerta ampia (cnsa2scan, cnsa-scan, Keyfactor) ed è un altro prodotto. Si può aggiungere come plugin di sorgente.
- Analisi dei sorgenti a pattern su molti linguaggi: CBOMkit e cdxgen la coprono già; chark la offre come plugin, ma la sua forza è l'artefatto compilato.
- Una piattaforma con UI e DB centrale: Dependency-Track esiste già. chark esporta in formati che Dependency-Track legge.

## Fonti

- [CycloneDX v1.7 released](https://cyclonedx.org/news/cyclonedx-v1.7-released) · [What's new in CycloneDX 1.7 (FOSSA)](https://fossa.com/blog/whats-new-cyclone-dx-1-7/) · [CycloneDX Authoritative Guide to CBOM](https://cyclonedx.org/guides/OWASP_CycloneDX-Authoritative-Guide-to-CBOM-en.pdf) · [ECMA-424 2nd ed.](https://safeguard.sh/resources/blog/cyclonedx-1-7-ecma-424-second-edition-ratification)
- [Cryptographic bill of materials (Wikipedia)](https://en.wikipedia.org/wiki/Cryptographic_bill_of_materials) · [Best CBOM tools 2026 (iTechGuides)](https://www.itechguides.com/which-cbom-tool-is-best-top-cryptography-bill-of-materials/)
- [open-quantum-secure](https://github.com/ElChefZ/open-quantum-secure) · [cnsa-scan](https://github.com/Metanlytics/cnsa-scan) · [cnsa2-pqc-scanner](https://github.com/figbit/cnsa2-pqc-scanner) · [PQBlocks cbom-scanner](https://github.com/PQBlocks/cbom-scanner) · [pqc-inventory](https://github.com/sushant-kadadi/pqc-inventory) · [sqan](https://github.com/Nahuel990/sqan) · [Static detection of PQC in stripped binaries (arXiv)](https://arxiv.org/pdf/2608.25122)
- [Open-source SCA tools 2026 (AppSec Santa)](https://appsecsanta.com/sca-tools/open-source-sca-tools) · [Grype vs Trivy 2026](https://lucaberton.com/blog/trivy-vs-grype-2026/)
- [NIST IR 8547 final (CSA)](https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/) · [NIST IR 8547 final (Quantum Computing Report)](https://quantumcomputingreport.com/nist-releases-final-ir-8547-establishing-definitive-post-quantum-cryptography-transition-timeline-and-deprecation-schedules/) · [PQC international comparison (Fraunhofer AISEC)](https://www.aisec.fraunhofer.de/en/spotlights/Competence-Center-PQC/developments-in-pqc.html)
- [CRA SBOM e reporting (noze)](https://www.noze.it/en/insights/cyber-resilience-act-sbom/) · [CRA reporting portal (TechTimes)](https://www.techtimes.com/articles/326249/20260901/eu-cyber-resilience-act-reporting-deadline-filing-portal-launches-same-day-it-becomes-mandatory.htm) · [EU CRA SBOM (Anchore)](https://anchore.com/sbom/eu-cra/)
- [NIST NVD triage (Serify)](https://serify.eu/news/nist-nvd-triage-european-vulnerability-intelligence-gap/) · [ENISA CVE TL-Root (CSA)](https://labs.cloudsecurityalliance.org/research/csa-research-note-enisa-cve-top-level-root-vulnerability-gov/) · [EUVD vs NVD](https://tobias-weiss.org/content/devops/euvd-vs-nvd-european-vulnerability-database)
- [State of VEX (OpenSSF)](https://openssf.org/blog/2026/01/08/signal-in-the-noise-an-industry-wide-perspective-on-the-state-of-vex/) · [What is OpenVEX (Chainguard)](https://edu.chainguard.dev/open-source/sbom/what-is-openvex/)
- [PQC vendors (Elisity)](https://www.elisity.com/blog/post-quantum-cryptography-vendors) · [SandboxAQ](https://sandboxaq.com/learn/cryptographic-risk-ai) · [Keyfactor + IBM](https://www.keyfactor.com/press-releases/keyfactor-and-ibm-consulting-launch-joint-solution-to-accelerate-enterprise-quantum-safe-transformation/)
