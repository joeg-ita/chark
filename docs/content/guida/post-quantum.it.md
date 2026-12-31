---
title: "Piano di migrazione PQC con scadenze NIST, CNSA 2.0, UE"
description: "Trova RSA, DH e curve ellittiche che un computer quantistico rompe e ottieni un piano di migrazione con le scadenze NIST IR 8547, CNSA 2.0, BSI e UE."
---

# Readiness post-quantum

`chark pqc` trasforma l'inventario della crittografia in un piano: cosa rompe un computer quantistico, fino a quando è ammesso, cosa lo sostituisce e quale aggiornamento offre il sostituto.

```sh
chark pqc shop.war --profile nist-ir8547,cnsa2
chark report SCAN_ID -f pqc --profile bsi-tr-02102      # altre regole, stessa scansione
```

Il piano è anche nel formato `html`. In CycloneDX i verdetti sono proprietà degli asset.

## Profili

| Profilo | Date per gli algoritmi vulnerabili al quantum |
|---|---|
| `nist-ir8547` (default) | Deprecati dopo il 2030, vietati dopo il 2035, qualunque sia la dimensione della chiave. |
| `eu-pqc-roadmap` (default) | Rischio medio: 2035. Lo scambio di chiavi è deprecato dopo il 2030, la data per i dati riservati per dieci anni o più. |
| `eu-pqc-high-risk` | 2030. |
| `bsi-tr-02102` | 2031 per lo scambio di chiavi, 2035 per le firme, 2029 per DSA. |
| `cnsa2` | Nuovi acquisti dal 2027, tutto entro il 2031. Solo i parametri più grandi. |

!!! warning "Una lettura, non un parere legale"
    I profili sono la lettura che chark dà dei documenti, ciascuno con la fonte e il giorno in cui è stato verificato. `cnsa2` è stato verificato su estratti e fonti secondarie, perché il documento della NSA non si è potuto scaricare. Per lo stesso motivo manca un profilo ANSSI.

Tutte le date a confronto, con quelle di Chrome e delle agenzie USA: [Scadenze post-quantum](../howto/pqc-deadlines.md).

## Verdetti { #verdicts }

| `QUANTUM` | Significato |
|---|---|
| `vulnerable` | Un computer quantistico lo rompe: RSA, DH, curve ellittiche. |
| `weak` | Non va usato nemmeno oggi: MD5, SHA-1, DES. |
| `hybrid` | Un algoritmo classico e uno post-quantum insieme. |
| `resistant` | Post-quantum, o simmetrico con abbastanza bit. |
| `unknown` | È scelto a runtime o negoziato. Non vuol dire sicuro. |

## Ciò che sai solo tu

Un profilo dà lo stesso verdetto a un MD5 che dà il nome ai file di una cache e a uno che controlla una firma. Di' [che cosa protegge la crittografia](contesto.md), e per quanto tempo, e il piano mette per primo ciò che è urgente.

## Un profilo tuo

Le regole sono dati. Un server può aggiungerne, o sostituirne una, e scegliere quelle predefinite:

```yaml title="chark-server.yml"
plugins:
  pqc:
    profiles: [nist-ir8547, acme]
    profile_files: [/etc/chark/acme.yaml]
```

```yaml title="/etc/chark/acme.yaml"
id: acme
title: ACME cryptographic policy
source: https://intranet.example.com/crypto
edition: "1"
checked: 2026-12-27
replace: {key-establishment: ML-KEM-768, signature: ML-DSA-65, cipher: AES-256, hash: SHA-256}
rules:
  - match: {families: [DSA]}
    status: disallowed
  - match: {vulnerable: true}
    phases: [{after: 2029-12-31, status: disallowed}]
```

I [profili incorporati](https://github.com/joeg-ita/chark/tree/master/internal/pqc/profiles) mostrano ogni tipo di regola.

## Leggerlo bene

- Sotto ogni passo c'è come farlo: prima le librerie che [il tuo codice chiama](crittografia.md#called), poi le altre del target negli stessi linguaggi, e la piattaforma. `no version known to chark has a post-quantum replacement` significa che aggiornare quella libreria non basta: il codice deve usarne un'altra, o aspettare.
- In un repository con più moduli i passi sono di ciascun modulo: `shop, in services/web` è il codice sotto la directory più vicina con un manifest, come `package.json`, `pom.xml` o `go.mod`, o con un lock file. Sono nominate solo le librerie che il modulo può usare.
- Gli stati sono quelli del giorno del report, non della scansione: una scansione di dicembre dice a gennaio che cosa è ammesso a gennaio. Quindi una [policy](policy.md) può fermare una release il cui codice non è cambiato. Il report dice il giorno. Una scansione fatta con `--as-of` conserva il suo.
- Una chiave RSA o EC può firmare o scambiare chiavi: se il codice non dice quale delle due, conta la data più vicina.
- Ciò che è solo collegato in un binario Go è a parte, perché nulla mostra che venga eseguito.
- Con TLS 1.3 e SSH lo scambio di chiavi è negoziato: senza una configurazione che indichi i gruppi, il piano dice che non si sa.
