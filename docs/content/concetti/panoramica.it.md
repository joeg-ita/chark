---
title: "Che cos'è chark: SBOM, CBOM e vulnerabilità in un grafo"
description: "Che cosa fa chark e che cosa no: un solo grafo di componenti, crittografia e vulnerabilità dell'artefatto che rilasci, e i principi su cui si basa."
---

# Panoramica

chark guarda l'artefatto che va in produzione e risponde a quattro domande: quali componenti contiene, quale crittografia usa, quali vulnerabilità lo riguardano e quanto è lontano dalla crittografia post-quantum. Le risposte vengono da un solo grafo, quindi non si contraddicono mai.

## Dove si colloca chark

```mermaid
flowchart LR
    CI["CI<br/>costruisce l'artefatto"] -->|chark scan| K["chark<br/>API + worker"]
    G[("repository git")] -.->|clone| K
    F[("OSV · KEV · EPSS<br/>NVD · EUVD")] -.->|copia quotidiana| K
    K --> B["SBOM e CBOM<br/>Dependency-Track, archivi"]
    K --> S["SARIF<br/>code scanning"]
    K --> H["Piano di migrazione<br/>persone"]
    K -->|codice di uscita| CI
```

| È | Non è |
|---|---|
| Uno scanner di artefatti compilati, e dei manifest dei repository. | Un analizzatore statico dei sorgenti: non cerca bug. Dei tuoi sorgenti legge solo le [chiamate alle librerie crittografiche](../guida/crittografia.md#source). |
| Un inventario della crittografia, collegata ai componenti che la usano o la forniscono. | Uno scanner di rete: non si collega ai tuoi server TLS o SSH. |
| Un gate per la pipeline, con le tue regole. | Un controllo di ciò che è in esecuzione: [ricontrolla le ultime scansioni](../guida/notifiche.md) quando cambiano i dati sulle vulnerabilità, non le tue macchine. |
| Un server con un client, così tutti ottengono gli stessi risultati. | Solo un comando: [`chark-server try`](../guida/prova.md) scansiona una volta senza server, ma non conserva nulla e non è un gate. |

## Principi

- **Conta l'artefatto.** Ciò che è dichiarato e ciò che è impacchettato possono essere diversi. chark apre il file che rilasci, archivi annidati compresi.
- **Le prove prima delle dichiarazioni.** Ogni risultato dice dove è stato trovato e quanto è sicuro. Una dichiarazione VEX non prevale su una funzione vulnerabile trovata nel binario.
- **"Non verificato" non è "a posto".** Un componente senza versione esatta, un ecosistema senza dati, un algoritmo scelto a runtime vengono sempre segnalati. Un gate che non può decidere esce con un errore.
- **Le scansioni non dipendono da servizi.** I dati sulle vulnerabilità sono nel tuo database. La rete serve solo a scaricare un repository o un'immagine, o a un plugin attivato dall'amministratore.
- **Un inventario non è un piano.** Che cosa cambiare per primo dipende da [quanto devono restare segreti i dati](../guida/contesto.md), da [chi si fida di una chiave](../guida/fiducia.md) e da [quale versione offre il sostituto](../guida/simulazione.md).
- **Il risultato resta.** Il server conserva il grafo: formati, profili e policy nuovi si applicano alle scansioni vecchie, senza l'artefatto.

## Il modello

| Concetto | Che cos'è |
|---|---|
| **Progetto** | Un contenitore di applicazioni, con membri, chiavi, impostazioni, policy e documenti VEX. |
| **Target** | Un'applicazione del progetto: un repository git o un artefatto. |
| **Scansione** | Un'esecuzione su un target, con il suo grafo. |
| **Report** | Il grafo in un formato, scritto quando lo chiedi. |
| **Gate** | Ciò che decide il codice di uscita: `--fail-on` o le [policy](../guida/policy.md). |

Il [Glossario](glossario.md) raccoglie gli altri termini.

## Prossimi passi

- [Architettura](architettura.md): i due programmi e cosa succede in una scansione.
- [Modello dei dati](modello.md): il grafo, e quanto fidarsene.
