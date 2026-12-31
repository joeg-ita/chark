---
title: "Modello dei dati: componenti, asset crittografici, legami"
description: "Il grafo di una scansione: componenti, asset crittografici, vulnerabilità e le relazioni contains, uses e provides, con prove e confidenza per ciascuno."
---

# Modello dei dati

Il risultato di una scansione è un grafo. Il formato `chark-json` è il grafo stesso: gli altri formati ne sono viste.

```mermaid
flowchart LR
    APP["shop.war"] -->|contains| L["bcprov-jdk18on 1.77"]
    APP -->|uses| TLS["TLS 1.2"]
    L -->|provides| ALG["RSA · AES · …"]
    CVE["CVE-2025-14813"] -->|affects| L
```

## Componenti

| Campo | Significato |
|---|---|
| `purl` | Il [package URL](https://github.com/package-url/purl-spec), con cui si confrontano le vulnerabilità. |
| `locations` | Dove si trova, archivi annidati compresi: `app.ear!/web.war!/WEB-INF/lib/x.jar`. |
| `identification` | Il metodo e la confidenza, da 0 a 1. I metadati Maven valgono più del nome di un file. |
| `scope` | `excluded` per ciò che serve solo allo sviluppo: non conta nei gate. |
| `hashes`, `licenses` | Quelli del file, e quelle dichiarate. |

## Crittografia

Un crypto asset è un algoritmo, un protocollo, un certificato o una chiave. Due relazioni restano distinte, perché significano cose diverse:

- **uses**: un file mostra che il componente chiede quell'algoritmo, o lo ha configurato.
- **provides**: il codice dell'algoritmo è nel componente, come è normale per una libreria. Nulla dice che venga eseguito.

Dove il codice chiama una libreria, la prova dell'uso dice quale: `api` è il nome di ciò che viene chiamato, e `library` il componente di cui fa parte. Così da un algoritmo si arriva alla libreria da aggiornare, e alle sue vulnerabilità. `library` manca per la piattaforma, come `javax.crypto`, e dove chark non è sicuro: vedi i [limiti](../guida/crittografia.md#called).

Un algoritmo solo fornito è contato nella tabella, non elencato.

## Vulnerabilità

Gli avvisi sullo stesso problema diventano una sola vulnerabilità, con il CVE come ID e gli altri come alias. Per ogni componente dice quali avvisi lo affermano, le versioni che la correggono e, se c'è, la *valutazione*: non affetto, e perché.

## Quanto fidarsene { #confidence }

| Il report dice | Significa |
|---|---|
| `unchecked` nei dati sulle vulnerabilità | Mancano i dati per quell'ecosistema: non si sa nulla. |
| Componenti senza versione esatta | `flask>=2` o una libreria rilocata non si possono confrontare. Il report dice quanti sono. |
| Gravità `unknown` | Nessuna fonte ne dà una. Non vuol dire bassa. |
| "chosen at run time" | Il nome dell'algoritmo non è nel codice: può essere uno qualsiasi. |
| "linked" in un binario Go | La funzione è nel programma. Potrebbe non essere mai chiamata. |
| File saltati | È stato raggiunto un limite, o un archivio è danneggiato: i warning dicono quale. |
