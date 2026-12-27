# Cosa si può scansionare

```sh
chark scan app.ear                                        # un file
chark scan ./my-repo                                      # una directory
chark scan https://github.com/joeg-ita/chark --ref v1.2   # un repository, clonato dal server
chark scan --target api                                   # il repository registrato nel target
```

Un argomento con `://` è un URL git, ogni altro è un percorso locale.

## Ecosistemi { #ecosystems }

| Ecosistema | Cosa viene letto |
|---|---|
| **Java** | jar, war, ear, sar, hpi/jpi e aar annidati a ogni livello; jar shaded nei fat jar; `MANIFEST.MF`; `pom.xml` con proprietà e dependencyManagement; `gradle.lockfile`. |
| **Go** | Informazioni di build dei binari (ELF, PE, Mach-O): moduli, sostituzioni, versione della standard library; `go.mod`. |
| **Python** | `METADATA` e `PKG-INFO`, anche dentro i wheel; `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`. |
| **npm** | `package-lock.json` v1–v3, `npm-shrinkwrap.json`. |

Gli archivi zip e tar vengono aperti ovunque si trovino. Per un altro ecosistema basta un [plugin](../plugins/scrivere.md). Le immagini container non vengono lette.

!!! note "Jar senza metadati"
    Un jar senza metadati Maven riceve il groupId da una tabella (Bouncy Castle, Tink, Spring…) che puoi estendere con `plugins.java.groups`. Con `central_lookup: true` il server lo cerca per SHA-1 su Maven Central: questo usa la rete. Anche le librerie copiate sotto un altro package vengono riconosciute, ma di solito senza versione.

## Target

Una scansione appartiene a un target del progetto. Se non indichi `--target`:

- un URL git va al target che ha quel repository;
- altrimenti il nome viene dal repository, dalla directory, o dal file senza estensione: `App.jar` diventa `app`.

Un target mancante viene aggiunto. Usa `--target` quando il nome del file contiene la versione: `app-1.2.3.jar` creerebbe un target per ogni versione.

```sh
chark target create api --repo https://github.com/acme/api --ref main
chark target list
```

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
| Durata, clone compreso | 30 minuti | `scan.timeout` |
| Annidamento degli archivi | 8 | `scan.max_depth` |
| Dimensione di un file, di un archivio annidato | 512 MiB, 1 GiB | `scan.max_file_size`, `scan.max_nested_size` |
| Byte totali letti | 8 GiB | `scan.max_total_bytes` |

Un progetto o una scansione possono solo abbassarli.
