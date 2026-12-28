# Searching across projects

Where is log4j used? Who has this CVE? The server answers at once, without scanning: it looks in the last result of every target of the projects that you can see.

## A component { #component }

```sh
chark search component log4j-core                              # any version
chark search component log4j-core --version "<2.15.0"
chark search component "org.springframework:*" --version "5.3.*"
```

```text
PROJECT  TARGET    COMPONENT                            VERSION  ECOSYSTEM  SCAN
billing  invoices  org.apache.logging.log4j:log4j-core  2.14.1   maven      6f1c…
shop     checkout  org.apache.logging.log4j:log4j-core  2.13.0   maven      0b7e…
```

- The **name** is whole, with or without its group; `*` stands for anything and case does not matter.
- `--version` accepts a version (`2.14.1`), a family (`2.14.*`) or limits (`">=2.0, <2.15"`), compared with the rules of the ecosystem.
- `--ecosystem` tells apart packages with the same name, for example `npm`.

`chark report SCAN_ID` says in which files it is.

## A vulnerability { #vulnerability }

```sh
chark search vulnerability CVE-2021-44228        # also GHSA-…, GO-…
chark search vulnerability --exploited           # all those used in attacks
chark search vulnerability --severity critical
```

The column `ASSESSMENT` has the status of an [assessment](vex.md): with `not_affected` and `fixed` the target is not at risk.

A vulnerability published today is found as soon as the server has the new data and has [checked the targets again](vulnerabilita.md#recheck). If you cannot wait, look for the component with its versions.

## When the list is empty { #empty }

An empty list means "not in the last results", not "nowhere". What the search could not see is said on stderr, and in `coverage` in the API:

| Note | Meaning |
|---|---|
| `components without vulnerability data` | For those components nobody knows: they may be affected. |
| `not searchable, or not yet` | The server is still reading those results, or one cannot be read. After an upgrade of chark it reads them all: some minutes. |
| `a version that cannot be compared` | With `--version`, components without a valid version are not listed. Search without it to see them. |

These are never searched: targets without a successful scan, scans `--as-of` a date, results before the last one, [archived projects](progetti.md).

## Who sees what

Only the projects of which you are a member; `system-admin` and `auditor` see all of them. An API key sees only its own project. The option `--project` does not count.

The routes are `GET /search/components` and `GET /search/vulnerabilities`: see [HTTP API](api.md#routes).
