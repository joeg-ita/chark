---
title: "Architettura di uno scanner SBOM e CBOM in Go"
description: "Come lavorano insieme server e client di chark, che cosa succede durante una scansione e che ruolo hanno plugin, processi isolati e PostgreSQL."
---

# Architettura

Due programmi, compilati dallo stesso modulo.

| Programma | Cosa fa |
|---|---|
| `chark-server` | API, coda, worker, plugin, progetti e credenziali. Lo stato è in PostgreSQL; gli artefatti attendono su disco finché non vengono scansionati. |
| `chark` | Invia l'artefatto, attende, scrive i report. Non ha motore, plugin né database: un test verifica che non li contenga nemmeno. |

```mermaid
flowchart TB
    subgraph R["Richiesta"]
        direction LR
        CLI["chark"] -->|"upload o URL git"| API["API HTTP<br/>ruoli · audit"]
        API --> Q[("Coda<br/>PostgreSQL")] --> W["Worker"]
    end
    subgraph V["Visita"]
        direction LR
        S["Source<br/>dir · file · clone"] --> E["Motore"]
        E --> C["Cataloger"] --> G[("Grafo")]
        E --> D["Detector crittografici"] --> G
    end
    subgraph A["Analisi"]
        direction LR
        DB[("Dati sulle<br/>vulnerabilità")] --> M["Matcher"] --> N["Analyzer<br/>reachability · pqc"]
        N --> J[("chark-json")] -->|"su richiesta"| P["Reporter"]
    end
    R --> V --> A
```

## Cosa succede in una scansione

1. **Richiesta.** Il client impacchetta una directory in `tar.gz`, senza i percorsi esclusi, o invia il file così com'è. Il server ne calcola lo SHA-256 mentre lo scrive su disco. Per un URL git non c'è upload.
2. **Coda.** La scansione è `queued`. La prende un worker di uno qualsiasi dei server che condividono il database: `running`. Se quel server muore, la scansione torna in coda, una sola volta.
3. **Visita.** Il motore legge ogni file una volta e lo passa ai plugin che lo vogliono, in parallelo. Un archivio viene aperto come un albero a sé, fino a `max_depth`, entro limiti di dimensione e di byte totali che proteggono dalle zip bomb.
4. **Grafo.** Componenti, crittografia e relazioni vengono uniti e ordinati. Due scansioni dello stesso file danno lo stesso grafo.
5. **Confronto.** I componenti con una versione esatta sono confrontati con i dati locali sulle vulnerabilità, con le regole di versione del loro ecosistema.
6. **Analisi.** Reachability Go, documenti VEX del progetto e profili post-quantum.
7. **Risultato.** Il grafo è salvato come `chark-json` e l'artefatto viene eliminato. Gli stati sono `succeeded`, `failed` o `canceled`.

Ogni report, confronto e policy parte dal grafo salvato.

## Più di un server

Più server possono lavorare sullo stesso database se condividono anche `data_dir`, dove attendono gli upload. La coda, i limiti sui login e l'orario degli aggiornamenti delle vulnerabilità sono nel database, quindi valgono per tutti.

## Codice

| Percorso | Contenuto |
|---|---|
| `pkg/plugin`, `pkg/model`, `pkg/api` | I contratti pubblici: plugin, grafo, tipi dell'API. |
| `internal/engine` | Visita, smistamento ai plugin, ordine degli analyzer. |
| `internal/server`, `internal/authn`, `internal/authz` | API, autenticazione, ruoli. |
| `internal/web` | Pagine per il browser, file statici dentro il server. |
| `internal/jobs`, `internal/store` | Coda, worker e PostgreSQL. |
| `internal/vulndb`, `internal/versions` | Dati sulle vulnerabilità, snapshot, confronto delle versioni. |
| `internal/pqc`, `internal/kb` | Profili post-quantum, conoscenza su algoritmi e librerie. |
| `plugins/` | I plugin incorporati. |

[Sviluppo](../sviluppo.md) spiega come compilarlo e provarlo.
