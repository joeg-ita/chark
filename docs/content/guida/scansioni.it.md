---
title: "Scansionare jar, wheel, binari Go, repository e immagini"
description: "Quali file, linguaggi, lock file, archivi e immagini container legge chark, come scansionarli e che cosa fare se qualcosa non si può identificare."
---

# Cosa si può scansionare

```sh
chark scan app.ear                                        # un file
chark scan ./my-repo                                      # una directory
chark scan https://github.com/joeg-ita/chark --ref v1.2   # un repository, clonato dal server
chark scan docker://ghcr.io/acme/shop:1.2                 # un'immagine, scaricata dal server
chark scan --target api                                   # il repository registrato nel target
```

Un argomento con `docker://` è un'[immagine](#images), un altro con `://` è un URL git, ogni altro è un percorso locale.

## Ecosistemi { #ecosystems }

| Ecosistema | Cosa viene letto |
|---|---|
| **Java, Kotlin, Scala** | jar, war, ear, sar, hpi/jpi e aar annidati a ogni livello; jar shaded nei fat jar; `MANIFEST.MF`; `pom.xml` con proprietà, dependencyManagement e i parent e i BOM nello stesso repository; `gradle.lockfile`. |
| **Go** | Informazioni di build dei binari (ELF, PE, Mach-O): moduli, sostituzioni, versione della standard library; `go.mod`. |
| **Python** | `METADATA` e `PKG-INFO`, anche dentro i wheel; `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`; `pyproject.toml`, `Pipfile`, `setup.cfg`, `setup.py`. |
| **JavaScript, TypeScript** | `package-lock.json` v1–v3, `npm-shrinkwrap.json`, `yarn.lock` (Yarn 1 e successivi), `pnpm-lock.yaml`, `bun.lock`, `deno.lock`; pacchetti installati in `node_modules`; `package.json`. |
| **C#, .NET** | `*.deps.json` delle applicazioni pubblicate, `packages.lock.json`, `project.assets.json`, `packages.config`, `.nuspec` nei pacchetti; gli assembly (`.dll`, `.exe`); `.csproj`, `.fsproj` e `.vbproj` con `Directory.Packages.props`. |
| **C, C++** | Conan: `conan.lock`, `conanfile.txt`. vcpkg: `vcpkg.json`, elenco dei pacchetti installati. I port tenuti nel repository contano con la loro versione. |
| **PHP** | `composer.lock`, `vendor/composer/installed.json`; `composer.json`. |
| **Rust** | `Cargo.lock`; binari (ELF, PE, Mach-O), vedi sotto; `Cargo.toml`. |
| **Ruby** | `Gemfile.lock`, `gems.locked`, gem installate, file `.gem`; `Gemfile`, `*.gemspec`. |
| **Dart, Flutter** | `pubspec.lock`. |
| **Swift, Objective-C** | `Package.resolved` dello Swift Package Manager e di Xcode, `Podfile.lock` di CocoaPods. |
| **Elixir, Erlang** | `mix.lock`, `rebar.lock`. |
| **GitHub Actions** | Le action usate dai workflow, come dipendenze di sviluppo. |

Gli archivi zip e tar vengono aperti ovunque si trovino. Per un altro ecosistema basta un [plugin](../plugins/scrivere.md).

Ciò che un manifest chiede non è ciò che viene installato. Un `package.json`, `Cargo.toml`, `composer.json`, `Gemfile` o `pyproject.toml` viene letto solo se manca il suo lock file: dà le dipendenze dirette, e la versione solo se è esatta. Un avviso dice `no lock file`, e [`--fail-on`](vulnerabilita.md#unchecked) esce con `2`. Anche un progetto .NET dà solo i suoi pacchetti diretti.

!!! note "Dipendenze delle dipendenze in Maven"
    Un `pom.xml` nomina solo quelle dirette. Per averle tutte scansiona l'artefatto compilato, oppure accendi `plugins.java.resolve_transitive`: il server legge i POM da Maven Central, o dal tuo `repository_url`. Questo usa la rete.

## Test { #tests }

Un lock file o una libreria in una directory di test (`test`, `tests`, `testdata`, `fixtures`, `spec`…) non viene distribuito. I suoi componenti sono elencati con scope `excluded` e la proprietà `chark:test`, e non contano per `--fail-on`. `scan.mark_tests: false` li tratta come gli altri.

!!! warning "C e C++: le librerie più comuni"
    Nessun database pubblico ha i pacchetti di Conan e vcpkg. chark conosce i nomi nel NVD di circa 220 librerie, come OpenSSL, zlib e curl, e [confronta quelle](vulnerabilita.md#cpp). Le altre sono nominate in un avviso come non controllate, e `--fail-on` esce con `2`. Per accettarlo, escludi quei file o spegni il plugin `cpp`.

!!! note "Binari Rust"
    Un programma compilato con [cargo-auditable](https://github.com/rust-secure-code/cargo-auditable) contiene l'elenco completo dei suoi crate. Negli altri chark trova quelli nominati nei messaggi del programma: di solito molti, mai con la certezza che siano tutti. Se la build ha rimosso i percorsi, nessuno.

!!! note "Jar senza metadati"
    Un jar senza metadati Maven riceve il groupId da una tabella (Bouncy Castle, Tink, Spring…) che puoi estendere con `plugins.java.groups`. Con `central_lookup: true` il server lo cerca per SHA-1 su Maven Central: questo usa la rete. Anche le librerie copiate sotto un altro package vengono riconosciute, ma di solito senza versione.

## Target

Una scansione appartiene a un target del progetto. Se non indichi `--target`:

- un URL git va al target che ha quel repository;
- un'immagine di un registro va a quello con il suo nome e `-image`: `ghcr.io/acme/shop:1.2` diventa `shop-image`;
- altrimenti il nome viene dal repository, dalla directory, o dal file senza estensione: `App.jar` diventa `app`.

Un target mancante viene aggiunto. Usa `--target` quando il nome del file contiene la versione: `app-1.2.3.jar` creerebbe un target per ogni versione.

```sh
chark target create api --repo https://github.com/acme/api --ref main
chark target list
```

## Immagini container { #images }

```sh
chark scan docker://alpine:3.20                                   # Docker Hub, se manca il registro
chark scan docker://ghcr.io/acme/shop@sha256:… --platform linux/arm64
docker save shop:1.2 -o shop.tar && chark scan shop.tar           # senza un registro
```

chark scansiona i file che vedrebbe un container: ciò che un livello superiore elimina o sostituisce non è nei risultati. Gli archivi di `docker save` (anche di Podman, Buildah e Skopeo) e quelli con il layout OCI vengono riconosciuti da soli; salva un'immagine alla volta.

Oltre alle librerie dell'applicazione, legge i pacchetti della distribuzione:

| Pacchetti | Distribuzioni |
|---|---|
| **deb** | Debian, Ubuntu e le immagini "distroless". |
| **apk** | Alpine, Wolfi. |
| **rpm** | Red Hat Enterprise Linux e UBI, Rocky Linux, AlmaLinux, Fedora, SUSE e le altre con un database RPM. |

Non tutte hanno [dati sulle vulnerabilità](vulnerabilita.md#distributions). Gli stessi pacchetti vengono letti in una directory con i file di un sistema.

- **Ciò che viene da un pacchetto**: una libreria Python installata da un pacchetto della distribuzione ha la proprietà `installedBy`, e le sue vulnerabilità sono quelle del pacchetto. La distribuzione le corregge senza cambiare la versione.
- **Certificati della distribuzione**: i certificati e le chiavi pubbliche dei suoi pacchetti, come quelli delle autorità pubbliche, non sono nel CBOM: la proprietà `crypto.trustedByDistribution` dell'immagine dice quanti sono. Le chiavi private ci sono sempre.
- **Piattaforma predefinita**: `linux/amd64`, se l'immagine ne ha molte.
- **Registri privati**: un token per l'host, come per git: `chark git-credential set ghcr.io -u UTENTE`. Per Docker Hub l'host è `docker.io`.

Della configurazione dell'immagine si leggono solo piattaforma, data ed etichette: chark non cerca password nelle sue variabili.

## Cosa non viene inviato

Una directory è impacchettata dal client senza i percorsi in `exclude` di `chark.yml` (`.git`, `.hg` e `.svn` di default). Il progetto può escluderne altri con `chark project update shop --exclude 'testdata/**'`. I link simbolici non vengono seguiti.

## Repository git

Il server clona solo via `https`, con profondità 1, e si collega solo a indirizzi pubblici, salvo quanto indicato in `git.private_hosts`. Per un repository privato, imposta un token per il suo host:

```sh
chark git-credential set github.com      # chiede il token
```

Submodule e file Git LFS non vengono scaricati: la scansione lo dice in un warning. Vedi il [modello di sicurezza](../operazioni/sicurezza.md).

## Limiti

| Limite | Default | Chiave |
|---|---|---|
| Dimensione di un upload | 2 GiB | `uploads.max_size` |
| Livelli compressi di un'immagine | 2 GiB | `images.max_size` |
| Durata, clone compreso | 30 minuti | `scan.timeout` |
| Annidamento degli archivi | 8 | `scan.max_depth` |
| Dimensione di un file, di un archivio annidato | 512 MiB, 1 GiB | `scan.max_file_size`, `scan.max_nested_size` |
| Byte totali letti | 8 GiB | `scan.max_total_bytes` |
| Memoria di una scansione | 2 GiB | `scan.max_memory` |

Un progetto o una scansione possono solo abbassarli.
