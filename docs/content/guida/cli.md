---
title: "chark CLI reference: commands, options and exit codes"
description: "All the commands of the chark client with their options: scans, SBOM and CBOM, reports, comparisons, policies, projects, users and exit codes."
---

# CLI: `chark`

```sh
chark [OPTIONS] COMMAND
```

`chark COMMAND --help` lists the options of a command.

## Global options { #global }

| Option | Environment | Meaning |
|---|---|---|
| `--server URL` | `CHARK_SERVER` | Address of the server. |
| `-p`, `--project SLUG` | `CHARK_PROJECT` | Project. Not needed with an API key, or if you are a member of only one. |
|  | `CHARK_API_KEY` | API key, instead of the session of `chark login`. No option accepts it. |
| `-c`, `--config FILE` | `CHARK_CONFIG` | Configuration file: see [Configuration](../operazioni/configurazione.md#client). |
| `--json` |  | Writes lists and objects as JSON, for scripts. |
| `-v`, `-q`, `--log-format text\|json` |  | More log, only errors, format of the log on stderr. `-q` and `json` also leave out the line with the ID of the scan. |

## Exit codes { #exit-codes }

| Code | Meaning |
|---|---|
| `0` | Success. |
| `1` | `--fail-on` or a policy says no. |
| `2` | Error, or something that could not be checked. |

## Scanning { #scan }

| Command | What it does |
|---|---|
| `chark scan [PATH\|URL\|docker://IMAGE]` | Scans and writes the reports; `table` by default. |
| `chark sbom [PATH\|URL]` | The same, `cyclonedx-json` by default. |
| `chark cbom [PATH\|URL]` | The same, `cbom-json` by default. |
| `chark pqc [PATH\|URL]` | The same, `pqc` by default. |
| `chark report SCAN_ID` | Writes the reports of a past scan. |
| `chark diff OLD NEW` | What changed between two scans. [`--fail-on`](confronto.md) looks only at what is new, and accepts `crypto` too. |
| `chark simulate SCAN_ID [COMPONENT@VERSION…]` | What [would change](simulazione.md) with other versions; without them, the upgrades to do. `--suggest`, `--severity`, `--ecosystem`. |
| `chark scans list` | The scans, the newest first. `-t` only those of a target, `-n` how many (50). |
| `chark scans show ID` | State and data of a scan. |
| `chark scans cancel ID` | Cancels it. |
| `chark scans delete ID` | Deletes it, with its reports. |

Options of `scan`, `sbom`, `cbom` and `pqc`. Those marked with ● are also of `report`:

| Option |  | Meaning |
|---|---|---|
| `-f`, `--format FORMAT[=FILE]` | ● | [Format](report.md), repeatable. Without `=FILE` it writes to stdout. |
| `-o`, `--output DIR` | ● | Directory of the relative files. |
| `--fail-on LEVEL` | ● | `critical`, `high`, `medium`, `low`, `unknown` or `kev`: see [Vulnerabilities](vulnerabilita.md). |
| `--allow-unchecked` | ● | With `--fail-on`: only warns about [what was not checked](vulnerabilita.md#unchecked), instead of exiting with `2`. |
| `--policy` | ● | Applies the [policies](policy.md) of the server and of the project. |
| `--profile ID` | ● | Post-quantum [profiles](post-quantum.md), repeatable or separated by commas. |
| `-t`, `--target SLUG` |  | Target of the project (`CHARK_TARGET`). Without a path, its repository is scanned. |
| `--ref REF` |  | Branch, tag or commit of a repository. |
| `--platform OS/ARCH` |  | Which one of an [image](scansioni.md#images) that has many. |
| `--as-of DATE` |  | Vulnerabilities [known then](vulnerabilita.md#as-of). |
| `--exclude GLOB` |  | Paths not to scan, repeatable. |
| `--max-depth N`, `--timeout DURATION` |  | Lower limits than those of the server. |
| `--no-wait` |  | Writes the ID of the scan and does not wait. |

Ctrl-C cancels the scan, also on the server.

## Session { #session }

| Command | What it does |
|---|---|
| `chark login` | Opens the browser on the [identity provider](../integrazioni/oidc.md); `--no-browser` prints the address. |
| `chark login -u USER` | Logs in with a password. |
| `chark logout` | Ends the session. |
| `chark whoami` | Who you are for the server, with your roles. |
| `chark password` | Changes your password. |

## Search { #search }

| Command | What it does |
|---|---|
| `chark search component NAME` | Which targets use a component, in [any project](ricerca.md). `--version`, `--ecosystem`, `-n`. |
| `chark search vulnerability ID` | Which targets have a vulnerability. `--severity`, `--exploited`, `-n`. |
| `chark search crypto NAME` | Which targets use an algorithm, a certificate or a key. `--type`, `--quantum`, `--fingerprint`, `--library`, `-n`. |
| `chark trust [PROJECT]` | [Who trusts whom](fiducia.md): shared keys, who signed what, in which order to replace them. `--fingerprint`, `--all`. |

## Projects { #projects }

[Projects, roles and keys](progetti.md) explains who can do what.

| Command | What it does |
|---|---|
| `chark project list` | The projects you can see. |
| `chark project show SLUG` | Data and settings. |
| `chark project create SLUG` | Creates it. `--name`, `--admin USER` for the first `project-admin`. |
| `chark project update SLUG` | `--name`, `--exclude`, `--disable-plugin`, `--max-depth`, `--retention-days`. |
| `chark project archive SLUG` | Makes it read-only. |
| `chark project unarchive SLUG` | Makes it writable again. |
| `chark project delete SLUG --yes` | Deletes it with everything in it. |
| `chark target list` | The targets, with their last scan. |
| `chark target show SLUG` | A target. |
| `chark target create SLUG` | `--name`, `--repo URL`, `--ref REF`. |
| `chark target update SLUG` | The same options; an empty value removes the repository or the ref. |
| `chark target delete SLUG` | Deletes it with its scans. |
| `chark member list` | The members. |
| `chark member set USER ROLE` | `project-admin`, `scanner`, `viewer`. |
| `chark member remove USER` | Removes a member. |
| `chark member groups` | The groups with a role on the project. |
| `chark member set-group GROUP ROLE` | Gives one to a group: `oidc:NAME` or `ldap:NAME`. |
| `chark member remove-group GROUP` | Removes it. |
| `chark key list` | The API keys, without their value. |
| `chark key create NAME` | `--role scanner\|viewer`, `--ttl DURATION`. Only the key goes to stdout. |
| `chark key rotate KEY_ID` | Replaces it; `--grace` is how long the old one works (24h). |
| `chark key revoke KEY_ID` | Revokes it at once. |
| `chark git-credential list` | The hosts that have a token. |
| `chark git-credential set HOST` | Reads the token from the terminal or stdin; `-u` for the username. |
| `chark git-credential remove HOST` | Removes it. |
| `chark webhook list` | The [webhooks](notifiche.md) of the project. |
| `chark webhook set NAME` | Reads the URL from the terminal or stdin; `--format json\|slack`, `--threshold`, `--keep-url`, `--new-secret`. |
| `chark webhook test NAME` | Sends a trial message. |
| `chark webhook deliveries NAME` | The last messages, and how they went. |
| `chark webhook remove NAME` | Removes it. |

## Policies, VEX and context documents { #policies }

| Command | What it does |
|---|---|
| `chark policy list` | The policies that the project must respect. With `--global`, here and below, those of the server. |
| `chark policy show NAME` | Writes one. |
| `chark policy set NAME FILE` | Adds or replaces it. |
| `chark policy remove NAME` | Removes it, with its exceptions. |
| `chark policy check SCAN_ID` | Applies the policies to a scan; `--file` tries one without saving it. |
| `chark exception list` | The accepted violations, the expired ones too. |
| `chark exception add POLICY MESSAGE` | Accepts one for `--days`, with a `--reason`; `--target` limits it to one, `--global` is for a policy of the server. |
| `chark exception remove ID` | Removes an exception. |
| `chark vex list` | The VEX documents of the project. |
| `chark vex show NAME` | Writes one. |
| `chark vex set NAME FILE` | Adds or replaces it; `-` is stdin. |
| `chark vex remove NAME` | Removes it. |
| `chark context list` | The documents that say [what the cryptography protects](contesto.md), with how many statements have expired. |
| `chark context show NAME` | Writes one, in YAML. |
| `chark context set NAME FILE` | Adds or replaces it, from YAML or JSON; `-` is stdin. |
| `chark context remove NAME` | Removes it. |

## Server and client { #server }

| Command | What it does |
|---|---|
| `chark user list` | The users. |
| `chark user create USER` | `--role` for an administrative role, `--oidc` or `--ldap` for who logs in with the provider or the directory. |
| `chark user disable USER` | Disables a user and ends the sessions. |
| `chark user enable USER` | Enables a user again. |
| `chark user reset-password USER` | Sets a new password. |
| `chark user set-oidc USER` | From now on the user logs in with the provider, without a password. |
| `chark user set-ldap USER` | From now on the user logs in with the directory, without a password here. |
| `chark user set-role USER ROLE` | `system-admin`, `security-admin`, `user-admin`, `auditor`, `none`. |
| `chark group list` | The groups with an administrative role. |
| `chark group set-role GROUP ROLE` | Gives one to a group, or removes it with `none`. |
| `chark audit` | Audit events, the newest first. `-n` how many (50), `-p` only those of a project. |
| `chark plugin list` | The plugins of the server. |
| `chark config init [FILE]` | Writes a commented `chark.yml`. |
| `chark config validate` | Checks the configuration. |
| `chark version`, `chark --version` | Prints the version. |

The commands of the server are in [`chark-server`](../operazioni/server.md).
