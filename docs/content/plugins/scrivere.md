---
title: "Write a chark plugin in Go"
description: "Write a cataloger, a crypto detector, an analyzer or a report format for chark in Go, and test it without starting the scan engine."
---

# Writing a plugin

A plugin is a Go value with a name that implements one or more interfaces of `pkg/plugin`. It depends only on `pkg/plugin` and `pkg/model`.

| Interface | Job | Methods |
|---|---|---|
| `Source` | Opens a target as a tree of files. | `Detect`, `Open` |
| `Cataloger` | Finds components in a file. | `Match`, `Catalog` |
| `CryptoDetector` | Finds cryptography in a file. | `Match`, `Detect` |
| `Analyzer` | Works on the complete graph. | `Requires`, `Provides`, `Analyze` |
| `Reporter` | Writes the graph in a format. | `Formats`, `Write` |

## A cataloger

This one finds the PHP packages in `composer.lock`. It is the core of [`chark-plugin-composer`](https://github.com/joeg-ita/chark/blob/master/examples/chark-plugin-composer/main.go):

```go
func (*cataloger) Name() string { return "composer" }

// Match is called for every file: it must be cheap and must not read the content.
func (*cataloger) Match(f plugin.FileInfo) bool { return f.Name() == "composer.lock" }

func (c *cataloger) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	b, err := plugin.ReadAll(in, 64<<20)
	if err != nil {
		return nil, err
	}
	// … decode the file …
	out := &model.Partial{}
	out.AddComponent(&model.Component{
		Type: model.TypeLibrary, Ecosystem: "composer", Name: name, Version: version, PURL: purl,
		Locations: []string{in.File().Location}, FoundBy: c.Name(),
		Identified: model.Identification{Method: model.IDManifest, Confidence: 1, Evidence: in.File().Name()},
	})
	return out, nil
}
```

chark already reads this file with its plugin `php`: the example stays because it is short. If you try it, turn off `php`, or every package is listed twice.

The factory creates it from the options in `chark-server.yml`:

```go
func factory(cfg map[string]any, logger *slog.Logger) (plugin.Plugin, error) {
	c := cataloger{cfg: config{IncludeDev: true}, logger: logger}
	return &c, plugin.DecodeConfig(cfg, &c.cfg)   // unknown keys are an error
}
```

## Rules

- **`Match` is cheap.** It sees every file. `FileInfo.Header` has the first 512 bytes, to recognize a format.
- **The input is hostile.** Set a limit on what you read. An error stops that file, not the scan.
- **Say how you know.** `Identified` and `Locations` are what lets people trust the result.
- **Do not depend on the order.** The files are read in parallel.
- **Declare the network.** Implement `Offline() bool` and return `true` if you never use it.

## Test it

`pkg/plugin/plugintest` builds the inputs in memory, without the engine:

```go
in := plugintest.NewInput("composer.lock", []byte(`{"packages": [{"name": "acme/x", "version": "1.0"}]}`), nil)
got, err := p.(plugin.Cataloger).Catalog(t.Context(), in)
```

## Put it in chark

Either add it to `builtin` in `internal/app/app.go` and compile chark, or build it as a [program of its own](esterni.md) with the same code.
