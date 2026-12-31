---
title: "Architecture of an SBOM and CBOM scanner in Go"
description: "How the chark server and client work together, what happens during a scan, and how plugins, isolated processes and PostgreSQL fit in."
---

# Architecture

Two programs, built from the same module.

| Program | What it does |
|---|---|
| `chark-server` | API, queue, workers, plugins, projects and credentials. State is in PostgreSQL; the artifacts wait on disk until they are scanned. |
| `chark` | Sends the artifact, waits, writes the reports. It has no engine, plugins or database: a test checks that it does not even contain them. |

```mermaid
flowchart TB
    subgraph R["Request"]
        direction LR
        CLI["chark"] -->|"upload or git URL"| API["HTTP API<br/>roles · audit"]
        API --> Q[("Queue<br/>PostgreSQL")] --> W["Worker"]
    end
    subgraph V["Visit"]
        direction LR
        S["Source<br/>dir · file · clone"] --> E["Engine"]
        E --> C["Catalogers"] --> G[("Graph")]
        E --> D["Crypto detectors"] --> G
    end
    subgraph A["Analysis"]
        direction LR
        DB[("Vulnerability<br/>data")] --> M["Matcher"] --> N["Analyzers<br/>reachability · pqc"]
        N --> J[("chark-json")] -->|"on request"| P["Reporters"]
    end
    R --> V --> A
```

## What happens in a scan

1. **Request.** The client packs a directory as `tar.gz`, without the excluded paths, or sends the file as it is. The server computes its SHA-256 while writing it to disk. For a git URL there is no upload.
2. **Queue.** The scan is `queued`. A worker of any server that shares the database takes it: `running`. If that server dies, the scan goes back to the queue, once.
3. **Visit.** The engine reads every file once and gives it to the plugins that want it, in parallel. An archive is opened as a tree of its own, down to `max_depth`, within limits on size and total bytes that protect from zip bombs.
4. **Graph.** Components, cryptography and relationships are merged and sorted. Two scans of the same file give the same graph.
5. **Matching.** Components with an exact version are compared with the local vulnerability data, with the version rules of their ecosystem.
6. **Analysis.** Go reachability, the VEX documents of the project and the post-quantum profiles.
7. **Result.** The graph is saved as `chark-json` and the artifact is deleted. The states are `succeeded`, `failed` or `canceled`.

Every report, comparison and policy starts from the saved graph.

## More than one server

Several servers can work on the same database if they also share `data_dir`, where the uploads wait. The queue, the login limits and the schedule of the vulnerability updates are in the database, so they hold for all of them.

## Code

| Path | Content |
|---|---|
| `pkg/plugin`, `pkg/model`, `pkg/api` | The public contracts: plugins, graph, types of the API. |
| `internal/engine` | Visit, dispatch to the plugins, order of the analyzers. |
| `internal/server`, `internal/authn`, `internal/authz` | API, authentication, roles. |
| `internal/web` | Pages for the browser, static files inside the server. |
| `internal/jobs`, `internal/store` | Queue, workers and PostgreSQL. |
| `internal/vulndb`, `internal/versions` | Vulnerability data, snapshots, comparison of versions. |
| `internal/pqc`, `internal/kb` | Post-quantum profiles, knowledge about algorithms and libraries. |
| `plugins/` | The built-in plugins. |

[Development](../sviluppo.md) explains how to build and test it.
