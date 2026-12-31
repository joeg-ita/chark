---
title: "External plugins over gRPC"
description: "Run a chark plugin as a separate program over gRPC, with the same code as a built-in one, and set its digest and its limits on the server."
---

# External plugins

A plugin can be a program of its own, written with the same interfaces. The server starts it and talks to it over gRPC.

```go title="main.go"
func main() { external.Serve(factory) }   // the same factory of a built-in plugin
```

```sh
go build -o chark-plugin-composer ./examples/chark-plugin-composer
sha256sum chark-plugin-composer
```

```yaml title="chark-server.yml"
plugins:
  composer:                      # the name that the plugin gives itself
    external:
      command: /opt/chark/chark-plugin-composer
      sha256: 3b1f…              # another file is not started
    include_dev: false           # its own options
```

`chark plugin list` shows it among the others.

## How it runs

```mermaid
sequenceDiagram
    participant S as chark-server
    participant P as plugin
    S->>S: verifies the SHA-256
    S->>P: starts it, with a private TLS channel
    S->>P: configuration
    loop every file that it wants
        S->>P: file
        P->>S: reads the content
        P-->>S: components, cryptography
    end
    S->>P: stops it at the end of the scan
```

- One process for each scan. If the server dies, the plugin exits.
- It reads the files through the server: the artifact is not copied.
- What it writes on stdout and stderr goes to the log of the server.
- If it stops answering, the scan continues without it, with a warning.

!!! danger "It is not isolated"
    The plugin receives no environment variables, but it runs with the permissions of the server: it can read its files and use the network. Use only programs that you trust, in files that only the administrator can change.

## Limits

- It can be a source, a reporter, an analyzer, a cataloger or a crypto detector. Only the last three can be together in the same plugin.
- A plugin made for another version of the protocol or of the format of the scan is refused: build it again with the version of chark that you use.
- The official container image has only the server: mount the plugin in it, compiled with `CGO_ENABLED=0`.
