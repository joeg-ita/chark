---
title: "SBOM reports: CycloneDX, SPDX, SARIF, OpenVEX and HTML"
description: "Write the result of a scan as CycloneDX 1.7, SPDX 2.3, SARIF, OpenVEX or HTML, also later and without scanning again, and choose the right format."
---

# Reports

`-f FORMAT` writes to stdout, `-f FORMAT=FILE` to a file, and it can be repeated. `-o DIR` is the directory of the relative files.

```sh
chark scan shop.war -o out -f table -f cyclonedx-json=bom.json -f sarif=chark.sarif
chark report SCAN_ID -f html=report.html        # later, without scanning
```

| Format | Content | For |
|---|---|---|
| `table` | Summary for the terminal (default of `scan`). | People |
| `cyclonedx-json`, `cyclonedx-xml` | CycloneDX 1.7: components, cryptography and vulnerabilities. | Dependency-Track and other platforms |
| `cbom-json`, `cbom-xml` | CycloneDX 1.7, only the cryptography. | Cryptographic inventories |
| `spdx-json` | SPDX 2.3: components and licenses. | Who asks for SPDX |
| `sarif` | SARIF 2.1.0: the vulnerabilities. | GitHub and GitLab code scanning |
| `openvex-json` | OpenVEX: what is known about each vulnerability. | [Triage](vex.md) |
| `pqc` | The [migration plan](post-quantum.md), as text. | People |
| `html` | Everything in one file, without scripts. | People |
| `chark-json` | The complete graph. | Scripts, archives, [policies](policy.md) |

`chark sbom`, `chark cbom` and `chark pqc` are `chark scan` with another default format.

For a tool that does not read CycloneDX 1.7 yet, the administrator can set the older version:

```yaml title="chark-server.yml"
plugins:
  cyclonedx: {spec_version: "1.6"}
```

!!! note "Licenses"
    They are those that the packages declare. chark does not read the texts of the licenses.
