---
title: "Riferimento della CLI chark: comandi, opzioni, uscita"
description: "Tutti i comandi del client chark con le opzioni: scansioni, SBOM e CBOM, report, confronti, policy, progetti, utenti e codici di uscita."
---

# CLI: `chark`

```sh
chark [OPZIONI] COMANDO
```

`chark COMANDO --help` elenca le opzioni di un comando.

## Opzioni globali { #global }

| Opzione | Ambiente | Significato |
|---|---|---|
| `--server URL` | `CHARK_SERVER` | Indirizzo del server. |
| `-p`, `--project SLUG` | `CHARK_PROJECT` | Progetto. Non serve con una API key, o se sei membro di uno solo. |
|  | `CHARK_API_KEY` | API key, al posto della sessione di `chark login`. Nessuna opzione la accetta. |
| `-c`, `--config FILE` | `CHARK_CONFIG` | File di configurazione: vedi [Configurazione](../operazioni/configurazione.md#client). |
| `--json` |  | Scrive liste e oggetti in JSON, per gli script. |
| `-v`, `-q`, `--log-format text\|json` |  | Più log, solo errori, formato del log su stderr. `-q` e `json` omettono anche la riga con l'ID della scansione. |

## Codici di uscita { #exit-codes }

| Codice | Significato |
|---|---|
| `0` | Successo. |
| `1` | `--fail-on` o una policy dice di no. |
| `2` | Errore, o qualcosa che non si è potuto verificare. |

## Scansionare { #scan }

| Comando | Cosa fa |
|---|---|
| `chark scan [PATH\|URL\|docker://IMAGE]` | Scansiona e scrive i report; di default `table`. |
| `chark sbom [PATH\|URL]` | Lo stesso, di default `cyclonedx-json`. |
| `chark cbom [PATH\|URL]` | Lo stesso, di default `cbom-json`. |
| `chark pqc [PATH\|URL]` | Lo stesso, di default `pqc`. |
| `chark report SCAN_ID` | Scrive i report di una scansione passata. |
| `chark diff OLD NEW` | Cosa è cambiato tra due scansioni. [`--fail-on`](confronto.md) guarda solo le novità, e accetta anche `crypto`. |
| `chark simulate SCAN_ID [COMPONENT@VERSION…]` | Che cosa [cambierebbe](simulazione.md) con altre versioni; senza, gli aggiornamenti da fare. `--suggest`, `--severity`, `--ecosystem`. |
| `chark scans list` | Le scansioni, dalla più recente. `-t` solo quelle di un target, `-n` quante (50). |
| `chark scans show ID` | Stato e dati di una scansione. |
| `chark scans cancel ID` | La annulla. |
| `chark scans delete ID` | La elimina, con i suoi report. |

Opzioni di `scan`, `sbom`, `cbom` e `pqc`. Quelle con ● valgono anche per `report`:

| Opzione |  | Significato |
|---|---|---|
| `-f`, `--format FORMAT[=FILE]` | ● | [Formato](report.md), ripetibile. Senza `=FILE` scrive su stdout. |
| `-o`, `--output DIR` | ● | Directory dei file relativi. |
| `--fail-on LEVEL` | ● | `critical`, `high`, `medium`, `low`, `unknown` o `kev`: vedi [Vulnerabilità](vulnerabilita.md). |
| `--allow-unchecked` | ● | Con `--fail-on`: avvisa soltanto di [ciò che non è stato controllato](vulnerabilita.md#unchecked), invece di uscire con `2`. |
| `--policy` | ● | Applica le [policy](policy.md) del server e del progetto. |
| `--profile ID` | ● | [Profili](post-quantum.md) post-quantum, ripetibile o separati da virgole. |
| `-t`, `--target SLUG` |  | Target del progetto (`CHARK_TARGET`). Senza percorso, ne scansiona il repository. |
| `--ref REF` |  | Branch, tag o commit di un repository. |
| `--platform OS/ARCH` |  | Quale di un'[immagine](scansioni.md#images) che ne ha molte. |
| `--as-of DATE` |  | Vulnerabilità [note allora](vulnerabilita.md#as-of). |
| `--exclude GLOB` |  | Percorsi da non scansionare, ripetibile. |
| `--max-depth N`, `--timeout DURATION` |  | Limiti più bassi di quelli del server. |
| `--no-wait` |  | Scrive l'ID della scansione e non attende. |

Ctrl-C annulla la scansione, anche sul server.

## Sessione { #session }

| Comando | Cosa fa |
|---|---|
| `chark login` | Apre il browser sull'[identity provider](../integrazioni/oidc.md); `--no-browser` scrive l'indirizzo. |
| `chark login -u USER` | Accede con una password. |
| `chark logout` | Chiude la sessione. |
| `chark whoami` | Chi sei per il server, con i tuoi ruoli. |
| `chark password` | Cambia la tua password. |

## Ricerca { #search }

| Comando | Cosa fa |
|---|---|
| `chark search component NAME` | Quali target usano un componente, in [qualsiasi progetto](ricerca.md). `--version`, `--ecosystem`, `-n`. |
| `chark search vulnerability ID` | Quali target hanno una vulnerabilità. `--severity`, `--exploited`, `-n`. |
| `chark search crypto NAME` | Quali target usano un algoritmo, un certificato o una chiave. `--type`, `--quantum`, `--fingerprint`, `--library`, `-n`. |
| `chark trust [PROJECT]` | [Chi si fida di chi](fiducia.md): chiavi condivise, chi ha firmato che cosa, in quale ordine sostituirle. `--fingerprint`, `--all`. |

## Progetti { #projects }

[Progetti, ruoli e chiavi](progetti.md) spiega chi può fare cosa.

| Comando | Cosa fa |
|---|---|
| `chark project list` | I progetti che puoi vedere. |
| `chark project show SLUG` | Dati e impostazioni. |
| `chark project create SLUG` | Lo crea. `--name`, `--admin UTENTE` per il primo `project-admin`. |
| `chark project update SLUG` | `--name`, `--exclude`, `--disable-plugin`, `--max-depth`, `--retention-days`. |
| `chark project archive SLUG` | Lo rende di sola lettura. |
| `chark project unarchive SLUG` | Lo rende di nuovo modificabile. |
| `chark project delete SLUG --yes` | Lo elimina con tutto il contenuto. |
| `chark target list` | I target, con l'ultima scansione. |
| `chark target show SLUG` | Un target. |
| `chark target create SLUG` | `--name`, `--repo URL`, `--ref REF`. |
| `chark target update SLUG` | Le stesse opzioni; un valore vuoto toglie il repository o il ref. |
| `chark target delete SLUG` | Lo elimina con le sue scansioni. |
| `chark member list` | I membri. |
| `chark member set USER ROLE` | `project-admin`, `scanner`, `viewer`. |
| `chark member remove USER` | Toglie un membro. |
| `chark member groups` | I gruppi con un ruolo sul progetto. |
| `chark member set-group GROUP ROLE` | Ne dà uno a un gruppo: `oidc:NOME` o `ldap:NOME`. |
| `chark member remove-group GROUP` | Lo toglie. |
| `chark key list` | Le API key, senza il valore. |
| `chark key create NAME` | `--role scanner\|viewer`, `--ttl DURATA`. Su stdout va solo la chiave. |
| `chark key rotate KEY_ID` | La sostituisce; `--grace` è per quanto funziona ancora la vecchia (24h). |
| `chark key revoke KEY_ID` | La revoca subito. |
| `chark git-credential list` | Gli host che hanno un token. |
| `chark git-credential set HOST` | Legge il token dal terminale o da stdin; `-u` per lo username. |
| `chark git-credential remove HOST` | Lo toglie. |
| `chark webhook list` | I [webhook](notifiche.md) del progetto. |
| `chark webhook set NAME` | Legge l'URL dal terminale o da stdin; `--format json\|slack`, `--threshold`, `--keep-url`, `--new-secret`. |
| `chark webhook test NAME` | Invia un messaggio di prova. |
| `chark webhook deliveries NAME` | Gli ultimi messaggi, e com'è andata. |
| `chark webhook remove NAME` | Lo elimina. |

## Policy, documenti VEX e di contesto { #policies }

| Comando | Cosa fa |
|---|---|
| `chark policy list` | Le policy che il progetto deve rispettare. Con `--global`, qui e sotto, quelle del server. |
| `chark policy show NAME` | Ne scrive una. |
| `chark policy set NAME FILE` | La aggiunge o la sostituisce. |
| `chark policy remove NAME` | La toglie, con le sue eccezioni. |
| `chark policy check SCAN_ID` | Applica le policy a una scansione; `--file` ne prova una senza salvarla. |
| `chark exception list` | Le violazioni accettate, anche scadute. |
| `chark exception add POLICY MESSAGE` | Ne accetta una per `--days` giorni, con un motivo in `--reason`; `--target` la limita a uno, `--global` è per una policy del server. |
| `chark exception remove ID` | Toglie un'eccezione. |
| `chark vex list` | I documenti VEX del progetto. |
| `chark vex show NAME` | Ne scrive uno. |
| `chark vex set NAME FILE` | Lo aggiunge o lo sostituisce; `-` è stdin. |
| `chark vex remove NAME` | Lo toglie. |
| `chark context list` | I documenti che dicono [che cosa protegge la crittografia](contesto.md), con quante dichiarazioni sono scadute. |
| `chark context show NAME` | Ne scrive uno, in YAML. |
| `chark context set NAME FILE` | Lo aggiunge o lo sostituisce, da YAML o JSON; `-` è stdin. |
| `chark context remove NAME` | Lo toglie. |

## Server e client { #server }

| Comando | Cosa fa |
|---|---|
| `chark user list` | Gli utenti. |
| `chark user create USER` | `--role` per un ruolo amministrativo, `--oidc` o `--ldap` per chi entra con il provider o con la directory. |
| `chark user disable USER` | Disabilita un utente e ne chiude le sessioni. |
| `chark user enable USER` | Riabilita un utente. |
| `chark user reset-password USER` | Imposta una password nuova. |
| `chark user set-oidc USER` | Da ora l'utente entra con il provider, senza password. |
| `chark user set-ldap USER` | Da ora l'utente entra con la directory, senza password qui. |
| `chark user set-role USER ROLE` | `system-admin`, `security-admin`, `user-admin`, `auditor`, `none`. |
| `chark group list` | I gruppi con un ruolo amministrativo. |
| `chark group set-role GROUP ROLE` | Ne dà uno a un gruppo, o lo toglie con `none`. |
| `chark audit` | Eventi di audit, dai più recenti. `-n` quanti (50), `-p` solo quelli di un progetto. |
| `chark plugin list` | I plugin del server. |
| `chark config init [FILE]` | Scrive un `chark.yml` commentato. |
| `chark config validate` | Controlla la configurazione. |
| `chark version`, `chark --version` | Scrive la versione. |

I comandi del server sono in [`chark-server`](../operazioni/server.md).
