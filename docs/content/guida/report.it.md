---
title: "Report SBOM: CycloneDX, SPDX, SARIF, OpenVEX e HTML"
description: "Scrivi il risultato di una scansione in CycloneDX 1.7, SPDX 2.3, SARIF, OpenVEX o HTML, anche in seguito e senza scansionare di nuovo."
---

# Report

`-f FORMATO` scrive su stdout, `-f FORMATO=FILE` su un file, e si può ripetere. `-o DIR` è la directory dei file relativi.

```sh
chark scan shop.war -o out -f table -f cyclonedx-json=bom.json -f sarif=chark.sarif
chark report SCAN_ID -f html=report.html        # più tardi, senza scansionare
```

| Formato | Contenuto | Per |
|---|---|---|
| `table` | Riepilogo per il terminale (default di `scan`). | Persone |
| `cyclonedx-json`, `cyclonedx-xml` | CycloneDX 1.7: componenti, crittografia e vulnerabilità. | Dependency-Track e altre piattaforme |
| `cbom-json`, `cbom-xml` | CycloneDX 1.7, solo la crittografia. | Inventari crittografici |
| `spdx-json` | SPDX 2.3: componenti e licenze. | Chi chiede SPDX |
| `sarif` | SARIF 2.1.0: le vulnerabilità. | Code scanning di GitHub e GitLab |
| `openvex-json` | OpenVEX: ciò che si sa di ogni vulnerabilità. | [Triage](vex.md) |
| `pqc` | Il [piano di migrazione](post-quantum.md), come testo. | Persone |
| `html` | Tutto in un solo file, senza script. | Persone |
| `chark-json` | Il grafo completo. | Script, archivi, [policy](policy.md) |

`chark sbom`, `chark cbom` e `chark pqc` sono `chark scan` con un altro formato predefinito.

Per uno strumento che non legge ancora CycloneDX 1.7, l'amministratore può impostare la versione precedente:

```yaml title="chark-server.yml"
plugins:
  cyclonedx: {spec_version: "1.6"}
```

!!! note "Licenze"
    Sono quelle dichiarate dai pacchetti. chark non legge i testi delle licenze.
