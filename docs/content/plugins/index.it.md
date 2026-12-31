---
title: "Plugin incorporati: ecosistemi, crittografia, formati"
description: "I plugin di chark, uno per ogni ecosistema, detector crittografico, analizzatore e formato di report, con le opzioni e quelli attivi in partenza."
---

# Plugin incorporati

Ogni ecosistema, detector e formato è un plugin. `chark plugin list` mostra quelli del tuo server e se sono attivi.

| Plugin | Tipo | Cosa fa |
|---|---|---|
| `dir`, `file` | source | Aprono una directory o un file. |
| `java`, `go`, `python`, `npm`, `dotnet`, `cpp`, `php`, `rust`, `ruby`, `dart`, `cocoapods`, `swift`, `hex`, `github-actions` | cataloger | Trovano i [componenti](../guida/scansioni.md#ecosystems). |
| `os-packages` | cataloger | Legge i pacchetti delle [distribuzioni Linux](../guida/scansioni.md#images). |
| `java-crypto`, `go-crypto`, `source-crypto`, `key-material`, `crypto-config` | crypto detector | Trovano la [crittografia](../guida/crittografia.md). |
| `crypto-libraries` | analyzer | Aggiunge gli algoritmi offerti dalle librerie note. |
| `go-reachability` | cataloger, analyzer | Cerca le [funzioni vulnerabili](../guida/vex.md#go) nei binari Go. |
| `pqc` | analyzer, reporter | [Readiness post-quantum](../guida/post-quantum.md) e piano. |
| `table`, `native`, `cyclonedx`, `spdx`, `sarif`, `openvex`, `html` | reporter | Scrivono i [report](../guida/report.md). |

## Opzioni

Vanno sotto `plugins.<nome>` in `chark-server.yml`. Una chiave sconosciuta è un errore.

| Chiave | Default | Significato |
|---|---|---|
| `<qualsiasi>.enabled` | `true` | Accende o spegne il plugin. |
| `java.groups` | | groupId dei jar senza metadati, per nome: `{"acme-*": com.acme}`. |
| `java.include_test_scope` | `true` | Elenca anche le dipendenze di test di `pom.xml`, con scope `excluded`. |
| `java.central_lookup` | `false` | Li cerca per SHA-1 su Maven Central. **Usa la rete.** |
| `java.central_url` | Maven Central | Indirizzo di un mirror. |
| `java.resolve_transitive` | `false` | Aggiunge le dipendenze delle dipendenze di `pom.xml`, leggendone i POM. **Usa la rete.** |
| `java.repository_url` | Maven Central | Repository Maven da cui leggerli. |
| `npm.include_dev`, `php.include_dev` | `true` | Elenca anche le dipendenze di sviluppo, con scope `excluded`. |
| `python.include_unpinned` | `true` | Elenca anche i requisiti senza versione esatta. |
| `key-material.keystore_passwords` | | Password da provare sui keystore. |
| `source-crypto.dependencies` | `false` | Legge anche le copie delle dipendenze. |
| `source-crypto.tests` | `false` | Legge anche i test. |
| `source-crypto.max_size` | `8388608` | Byte del file più lungo letto; gli altri danno un avviso. Fino a 256 MiB. |
| `pqc.profiles` | `[nist-ir8547, eu-pqc-roadmap]` | Profili applicati se la scansione non ne indica. |
| `pqc.profile_files` | | File con [profili tuoi](../guida/post-quantum.md). |
| `cyclonedx.spec_version` | `"1.7"` | `"1.6"` per gli strumenti che non leggono ancora 1.7. |

Un progetto può spegnere alcuni dei plugin attivi, non accenderne altri:

```sh
chark project update shop --disable-plugin npm
```

## Altri plugin

[Scrivine uno](scrivere.md) in Go e compilalo dentro chark, oppure tienilo come [programma esterno](esterni.md).
