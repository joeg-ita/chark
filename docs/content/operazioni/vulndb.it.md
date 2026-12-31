---
title: "Database delle vulnerabilità offline: OSV, NVD, KEV, EPSS"
description: "Tieni una copia locale di OSV, NVD, KEV, EPSS ed EUVD in PostgreSQL, aggiornala ogni giorno e portala con snapshot firmati in una rete senza Internet."
---

# Database delle vulnerabilità

Le scansioni non chiedono mai a un servizio dei tuoi componenti: usano una copia dei database pubblici, nel PostgreSQL del server. [Vulnerabilità](../guida/vulnerabilita.md) spiega come vengono usate le fonti.

## Caricare e aggiornare

```sh
chark-server vulndb update        # scarica ciò che è cambiato
chark-server vulndb status        # cosa è caricato, e di quando
```

La prima volta scarica circa 750 MB, di cui 260 dal NVD e 150 dalle distribuzioni Linux; poi solo ciò che è cambiato. Un server può farlo da solo:

```yaml title="chark-server.yml"
vulndb:
  update_every: 24h                    # spento di default
  ecosystems: [maven, golang, pypi, npm, debian]    # di default tutti, tranne ubuntu e wolfi
```

Dopo un aggiornamento di chark che aggiunge ecosistemi, esegui `vulndb update`: fino ad allora le scansioni li segnalano come non controllati. Se `ecosystems` è nel tuo file di configurazione, aggiungi lì quelli nuovi. Per C e C++ non c'è nulla da aggiungere, ma serve il NVD: quando chark ha un nuovo elenco di librerie, l'aggiornamento successivo ne rilegge tutti i file.

L'elenco ha gli ecosistemi e le distribuzioni che usi. `ubuntu` (1 GB da scaricare) e `wolfi` (350 MB) non sono in quello predefinito. Senza, la scansione di un'immagine di quelle distribuzioni dice cosa aggiungere.

Più server sullo stesso database si dividono il lavoro.

Dieci minuti dopo la fine di un aggiornamento, i server [ricontrollano l'ultima scansione di ogni target](../guida/vulnerabilita.md#recheck). `vulndb.recheck: false` lo disattiva. La prima volta dopo un aggiornamento di chark, o dopo il caricamento dei dati, vengono ricontrollati tutti i target: quante scansioni compaiono dipende da ciò che si trova.

Le vecchie versioni dei record vengono conservate, per le [scansioni a una data passata](../guida/vulnerabilita.md#as-of): il database cresce a ogni aggiornamento che cambia qualcosa.

## Mirror e proxy

I download rispettano `HTTPS_PROXY`. Ogni fonte ha il suo indirizzo (`osv_url`, `kev_url`, `epss_url`, `nvd_url`, `euvd_url`, `friendsofphp_url`, `rubysec_url`), che può essere quello di un mirror; `""` la spegne.

## Server senza Internet

Un server collegato scrive un file firmato, gli altri lo caricano:

```sh
chark-server vulndb keygen snapshot.key                      # una volta: snapshot.key è segreta
chark-server vulndb export --key snapshot.key vulns.gz       # vulns.gz e vulns.gz.sig

# sul server senza Internet, con snapshot.key.pub
chark-server vulndb import --key snapshot.key.pub vulns.gz
```

- Le firme sono due, Ed25519 e ML-DSA-65 (post-quantum), e devono essere valide entrambe.
- Le fonti più vecchie di quelle del server vengono saltate, salvo `--force`.
- `vulndb verify` controlla il file senza caricarlo.

!!! warning "Porta la chiave pubblica per un'altra via"
    Se viaggia insieme allo snapshot, chi modifica l'uno può modificare anche l'altra.
