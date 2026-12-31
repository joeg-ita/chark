---
title: "Plugin esterni via gRPC"
description: "Esegui un plugin di chark come programma separato via gRPC, con lo stesso codice di uno incorporato, e configuralo sul server."
---

# Plugin esterni

Un plugin può essere un programma a sé, scritto con le stesse interfacce. Il server lo avvia e ci parla via gRPC.

```go title="main.go"
func main() { external.Serve(factory) }   // la stessa factory di un plugin incorporato
```

```sh
go build -o chark-plugin-composer ./examples/chark-plugin-composer
sha256sum chark-plugin-composer
```

```yaml title="chark-server.yml"
plugins:
  composer:                      # il nome che il plugin dà a sé stesso
    external:
      command: /opt/chark/chark-plugin-composer
      sha256: 3b1f…              # un altro file non viene avviato
    include_dev: false           # le sue opzioni
```

`chark plugin list` lo mostra tra gli altri.

## Come viene eseguito

```mermaid
sequenceDiagram
    participant S as chark-server
    participant P as plugin
    S->>S: verifica lo SHA-256
    S->>P: lo avvia, con un canale TLS privato
    S->>P: configurazione
    loop ogni file che vuole
        S->>P: file
        P->>S: legge il contenuto
        P-->>S: componenti, crittografia
    end
    S->>P: lo ferma alla fine della scansione
```

- Un processo per ogni scansione. Se il server muore, il plugin esce.
- Legge i file attraverso il server: l'artefatto non viene copiato.
- Ciò che scrive su stdout e stderr va nel log del server.
- Se smette di rispondere, la scansione prosegue senza, con un warning.

!!! danger "Non è isolato"
    Il plugin non riceve variabili d'ambiente, ma gira con i permessi del server: può leggerne i file e usare la rete. Usa solo programmi di cui ti fidi, in file che solo l'amministratore può modificare.

## Limiti

- Può essere una source, un reporter, un analyzer, un cataloger o un crypto detector. Solo gli ultimi tre possono stare insieme nello stesso plugin.
- Un plugin fatto per un'altra versione del protocollo o del formato della scansione viene rifiutato: ricompilalo con la versione di chark che usi.
- L'immagine container ufficiale contiene solo il server: monta lì il plugin, compilato con `CGO_ENABLED=0`.
