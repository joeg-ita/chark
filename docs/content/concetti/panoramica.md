# Overview

chark looks at the artifact that goes to production and answers four questions: which components are inside, which cryptography it uses, which vulnerabilities affect it, and how far it is from post-quantum cryptography. The answers come from one graph, so they never contradict each other.

## Where chark fits

```mermaid
flowchart LR
    CI["CI<br/>builds the artifact"] -->|chark scan| K["chark<br/>API + workers"]
    G[("git repository")] -.->|clone| K
    F[("OSV · KEV · EPSS<br/>NVD · EUVD")] -.->|daily copy| K
    K --> B["SBOM and CBOM<br/>Dependency-Track, archives"]
    K --> S["SARIF<br/>code scanning"]
    K --> H["Migration plan<br/>people"]
    K -->|exit code| CI
```

| It is | It is not |
|---|---|
| A scanner of compiled artifacts, and of the manifests of repositories. | A static analyzer of source code: it does not look for bugs. Of your sources it reads only the [calls to cryptographic libraries](../guida/crittografia.md#source). |
| An inventory of cryptography linked to the components that use or provide it. | A network scanner: it does not connect to your TLS or SSH servers. |
| A gate for the pipeline, with your rules. | A platform that watches your applications over time: it writes the standard formats that such platforms read. |
| A server with a client. | A command that works alone: the client has no engine, so everybody gets the same results. |

## Principles

- **The artifact counts.** What is declared and what is packaged can differ. chark opens the file that you ship, nested archives included.
- **Evidence before statements.** Every result says where it was found and how sure it is. A VEX statement does not overrule a vulnerable function found in the binary.
- **"Not checked" is not "fine".** A component without an exact version, an ecosystem without data, an algorithm chosen at run time are always reported. A gate that cannot decide exits with an error.
- **Scans do not depend on services.** The vulnerability data are in your database. The network is used only to clone a repository, or by a plugin that the administrator turned on.
- **The result stays.** The server keeps the graph: new formats, profiles and policies apply to old scans, without the artifact.

## The model

| Concept | What it is |
|---|---|
| **Project** | A container of applications, with its members, keys, settings, policies and VEX documents. |
| **Target** | One application of the project: a git repository or an artifact. |
| **Scan** | One run on a target, with its graph. |
| **Report** | The graph in a format, written when you ask for it. |
| **Gate** | What decides the exit code: `--fail-on` or the [policies](../guida/policy.md). |

The [Glossary](glossario.md) has the other terms.

## Next steps

- [Architecture](architettura.md): the two programs and what happens in a scan.
- [Data model](modello.md): the graph, and how much to trust it.
