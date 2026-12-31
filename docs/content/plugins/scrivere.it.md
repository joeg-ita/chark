---
title: "Scrivere un plugin di chark in Go"
description: "Scrivi in Go un cataloger, un detector crittografico, un analizzatore o un formato di report per chark, e provalo senza avviare il motore."
---

# Scrivere un plugin

Un plugin è un valore Go con un nome, che implementa una o più interfacce di `pkg/plugin`. Dipende solo da `pkg/plugin` e `pkg/model`.

| Interfaccia | Compito | Metodi |
|---|---|---|
| `Source` | Apre un target come albero di file. | `Detect`, `Open` |
| `Cataloger` | Trova componenti in un file. | `Match`, `Catalog` |
| `CryptoDetector` | Trova crittografia in un file. | `Match`, `Detect` |
| `Analyzer` | Lavora sul grafo completo. | `Requires`, `Provides`, `Analyze` |
| `Reporter` | Scrive il grafo in un formato. | `Formats`, `Write` |

## Un cataloger

Questo trova i pacchetti PHP in `composer.lock`. È il cuore di [`chark-plugin-composer`](https://github.com/joeg-ita/chark/blob/master/examples/chark-plugin-composer/main.go):

```go
func (*cataloger) Name() string { return "composer" }

// Match viene chiamato per ogni file: deve costare poco e non leggere il contenuto.
func (*cataloger) Match(f plugin.FileInfo) bool { return f.Name() == "composer.lock" }

func (c *cataloger) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	b, err := plugin.ReadAll(in, 64<<20)
	if err != nil {
		return nil, err
	}
	// … decodifica il file …
	out := &model.Partial{}
	out.AddComponent(&model.Component{
		Type: model.TypeLibrary, Ecosystem: "composer", Name: name, Version: version, PURL: purl,
		Locations: []string{in.File().Location}, FoundBy: c.Name(),
		Identified: model.Identification{Method: model.IDManifest, Confidence: 1, Evidence: in.File().Name()},
	})
	return out, nil
}
```

chark legge già questo file con il suo plugin `php`: l'esempio resta perché è breve. Se lo provi, spegni `php`, o ogni pacchetto comparirà due volte.

La factory lo crea dalle opzioni in `chark-server.yml`:

```go
func factory(cfg map[string]any, logger *slog.Logger) (plugin.Plugin, error) {
	c := cataloger{cfg: config{IncludeDev: true}, logger: logger}
	return &c, plugin.DecodeConfig(cfg, &c.cfg)   // le chiavi sconosciute sono un errore
}
```

## Regole

- **`Match` costa poco.** Vede ogni file. `FileInfo.Header` ha i primi 512 byte, per riconoscere un formato.
- **L'input è ostile.** Metti un limite a ciò che leggi. Un errore ferma quel file, non la scansione.
- **Di' come lo sai.** `Identified` e `Locations` sono ciò che permette di fidarsi del risultato.
- **Non dipendere dall'ordine.** I file vengono letti in parallelo.
- **Dichiara la rete.** Implementa `Offline() bool` e restituisci `true` se non la usi mai.

## Provarlo

`pkg/plugin/plugintest` costruisce gli input in memoria, senza il motore:

```go
in := plugintest.NewInput("composer.lock", []byte(`{"packages": [{"name": "acme/x", "version": "1.0"}]}`), nil)
got, err := p.(plugin.Cataloger).Catalog(t.Context(), in)
```

## Metterlo in chark

Aggiungilo a `builtin` in `internal/app/app.go` e compila chark, oppure costruiscilo come [programma a sé](esterni.md) con lo stesso codice.
