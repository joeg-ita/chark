# Benchmark of the cryptography found in source code

How much of the cryptography of a program does a tool find, and how much of what it reports is not there? This directory has the rules, the projects, what is really in them, and what each tool found. `go run ./cmd/chark-bench score` writes the tables from it.

**Status: it is ready to begin, and nobody has begun.** There are no projects, no reference and no figures. It needs somebody who does not write chark, nor another of the tools: see [Who writes the reference](#who-writes-the-reference).

The [first comparison](../docs/content/concetti/accuratezza.md#cryptography) had three weaknesses, that these rules remove: the authors of chark wrote the reference, the projects were all about encryption, and what a tool reports by mistake was not counted.

## The rules

They are fixed before the projects are known. The program applies those that it can.

1. **The projects are drawn.** Who writes the reference chooses a seed. For each language there are two groups, the projects of GitHub with the topic `encryption` and all of them. Of the hundred with the most stars in each, the order is the SHA-256 of the seed with the name, and the first that fits is taken: from 5 to 100 files to read, at most 200 KB, at least 500 stars, changed in the last year. Those used for chark before are left out.
2. **A project can be left out by hand only** if it is itself a library of cryptography, or if it is not a program. `projects.yaml` keeps the reason.
3. **The reference comes before the results.** `add` refuses a result as long as the reference is not finished. Who writes it runs no tool on the projects, not even to look.
4. **All the files are read.** The files to read are the sources, without the tests, the examples, the documentation and the copies of other projects. More paths can be left out with `exclude` in `projects.yaml`, before reading.
5. **A correction is written as a correction**, with the date and the reason, and the tables have the figures before and after. A reference that changes in another way stops the score. The authors of every tool can propose corrections, in an issue.
6. **Every tool is read in the same way**, from its CycloneDX, with the same [list of names](../internal/benchmark/families.yaml). A name that is not in the list stops the score.
7. **A tool that does not finish, or does not read a language, says so** with a status and a reason. The first table has only the projects that every tool read.
8. **The projects serve once.** When the figures are public the authors correct their tools on them: the next edition needs another seed.

## What counts

One point is a **family of algorithms in a file**: `src/keys.py` asks for RSA, however many times. The size of the key, the mode and the line do not count, but the lines are written so that others can check.

Something is there if the code of the project **asks for that algorithm**: it calls it, gives its name to a library, or implements it.

| Case | In the reference |
|---|---|
| `Cipher.getInstance("AES/GCM/NoPadding")` | `AES` |
| The name of the algorithm is a constant of another file | In the file with the call. In the one of the constant too, but `doubtful` |
| HMAC, HKDF, PBKDF2 or a signature with SHA-256 | `HMAC`, `HKDF`, `PBKDF2` or that of the signature. If the hash is only a parameter, `SHA-2` too, but `doubtful` |
| A key of an elliptic curve, ECDSA, ECDH | `EC`. Ed25519 is `EdDSA`, X25519 is `X25519` |
| The name comes from the user or the configuration, with no default in the code | Nothing |
| The code only imports a library, or names an algorithm in a comment, a message or a help text | Nothing |
| A list of names to recognize, to refuse or to show | `doubtful` |
| Code that never runs, or tests inside a source file | `doubtful` |
| Protocols (TLS, SSH), certificates, keys in files, random numbers, CRC | Nothing: they are not measured |

What is `doubtful` counts for nobody, neither right nor wrong. Write why.

- **Precision** is how much of what a tool reports is there; **recall** is how much of what is there it reports.
- An algorithm that a tool reports without a file is not counted: it may be only available in a library. The number is in `score -v`.
- What a tool reports outside the files to read is not counted either.

## Who writes the reference

Somebody who knows cryptography, reads the languages drawn, and does not work on any of the tools. Two people are better than one: they can divide the languages, or read the same project and discuss the differences before `add`. With `--language` the draw can be smaller.

If you want to do it, open an [issue](https://github.com/joeg-ita/chark/issues). Your name, or a pseudonym, is in the published tables. If an author of a tool writes a part, `independent` is `false` and the tables say so.

```sh
alias bench='go run ./cmd/chark-bench'

bench draw --seed "a sentence of yours"      # asks GitHub; GITHUB_TOKEN if it refuses. Commit projects.yaml at once
bench fetch ~/bench-sources                  # a directory for each project
bench sheet PROJECT ~/bench-sources/PROJECT  # reference/PROJECT.yaml, with all the files to read
```

Read each file, write what it asks for in `uses`, and delete it from `unread`:

```yaml
project: shop
author: Ada Example
independent: true
date: 2027-02-01
unread:
  - src/server.py
uses:
  - {file: src/keys.py, family: RSA, lines: [12, 40]}
  - {file: src/cache.py, family: MD5, lines: [8], note: names of the files}
  - {file: src/cli.py, family: AES, lines: [90], doubtful: only in the help text}
```

A project without cryptography has `uses: []`, and is as useful as the others. `bench check` says what is missing. Commit the references before anybody runs a tool: the history of git shows the order.

## Who runs the tools

For each tool and each project, from the same sources, with the defaults of the tool and the network it asks for. Write every option in `--command`.

```sh
p=shop; src=~/bench-sources/$p
bin/chark-server try "$src" -f cyclonedx-json="$p.json"
bench add chark "$p" "$p.json" --version 0.4.0 --command "chark-server try DIR -f cyclonedx-json"
bench add other "$p" --version 1.2 --status unsupported --reason "it does not read Rust"
bench score
bench score -v      # each mistake, to check it
```

`--root /app` removes the directory where a tool read the sources, if its paths begin with it. The document must be CycloneDX in JSON, with the algorithms as components and the files in `evidence.occurrences`, as `file` and `line`, or as `file#line`.

> The reading was tried on the documents of chark. For CBOMkit and cdxgen it follows the format, and has not been tried on their real output: compare `score -v` with the document the first time.

## A correction

```yaml
  - {file: src/a.py, family: DSA, removed: {date: 2027-03-01, reason: it is ML-DSA}}
  - {file: src/b.py, family: AES, lines: [3], added: {date: 2027-03-01, reason: not seen in the first reading; found by cdxgen}}
```

Say in the reason which tool made you look again: a correction that comes from what one tool found favors that tool.

## Limits

- Small projects, that one person can read. In large ones the names of the algorithms go through more files.
- Popular projects of GitHub are not the private ones where the tools are used.
- With one or two projects for each language, the figures of a single language say little: look at the totals, and at the mistakes.
- Whoever has read the documentation of a tool knows what it looks for. The reference must follow the code, not that list.
