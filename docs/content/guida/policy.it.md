---
title: "Policy di release in Rego per SBOM e vulnerabilità"
description: "Scrivi regole Rego che accettano o rifiutano una release in base a componenti, vulnerabilità, licenze e crittografia, con eccezioni che scadono."
---

# Policy in Rego

Una policy dice quando una scansione è accettabile. È scritta in [Rego](https://www.openpolicyagent.org/docs/policy-language), appartiene al progetto e la valuta il server.

```rego title="exploited.rego"
package chark

deny contains msg if {
	some v in input.vulnerabilities
	v.exploited
	msg := sprintf("%s is known to be exploited", [v.id])
}
```

```sh
chark policy check SCAN_ID --file exploited.rego     # per provarla, senza salvarla
chark policy set exploited exploited.rego
chark scan shop.war --policy                         # anche: report SCAN_ID --policy
```

## Regole

Il package è `chark`. Contano due regole, entrambe insiemi di messaggi:

| Regola | Effetto |
|---|---|
| `deny` | Ogni messaggio è una violazione: codice di uscita `1`. |
| `warn` | Viene mostrato, senza cambiare il codice di uscita. |

Un elemento può essere anche un oggetto con `msg` e altri campi a tua scelta.

Un progetto può avere 20 policy, al massimo di 256 KiB, e il server altrettante. Vengono valutate tutte.

## Input

`input` è la scansione nel formato `chark-json`. Il modo migliore per conoscerlo è guardarne una:

```sh
chark report SCAN_ID -f chark-json | jq '.vulnerabilities[0]'
```

| Percorso | Contenuto |
|---|---|
| `input.components[]` | `id`, `name`, `version`, `purl`, `scope`, `locations`, `licenses`. |
| `input.vulnerabilities[]` | `id`, `severity`, `exploited`, `epss.score`, `cwes`, `affects[]` con `component`, `fixed` e `assessment`. |
| `input.cryptoAssets[]` | `name`, `assetType`, `algorithm`, `certificate.notAfter`, `evidence`. |
| `input.pqc.assets[]` | `asset`, `quantum`, `status`, `linked`, `verdicts`. |
| `input.relationships[]` | `from`, `to`, `type`. |
| `input.metadata.vulnDB` | Data dei dati e `unchecked`; manca se le vulnerabilità non sono state cercate. |

[`release.rego`](https://github.com/joeg-ita/chark/blob/master/examples/policies/release.rego) è un esempio completo: gravità, vulnerabilità sfruttate, certificati scaduti, dati mancanti.

!!! warning "Ciò che manca è indefinito"
    In Rego una condizione su un campo assente è indefinita, non falsa, e la regola tace. `not a.assessment.status in {"fixed"}` non dice nulla di ciò che non ha una valutazione: scrivi una regola a parte e nega quella.

    ```rego
    dismissed(a) if a.assessment.status in {"not_affected", "fixed"}
    ```

## Policy del server

Un `security-admin` scrive le regole che ogni progetto deve rispettare. Vengono valutate insieme a quelle del progetto, che può aggiungerne altre ma non togliere queste.

```sh
chark policy check SCAN_ID --file company.rego       # prima provala su qualche scansione
chark policy set --global company company.rego       # vale subito, per ogni progetto
chark policy list                                    # quelle del progetto e del server
```

!!! warning "Vale dal controllo successivo"
    Una nuova policy del server può fermare le pipeline di tutti. Comincia con `warn`, e passa a `deny` quando i progetti sono pronti.

I progetti decidono comunque cosa scansionare (`--exclude`, `--disable-plugin`) e scrivono i [documenti VEX](vex.md) e quelli sulla [loro crittografia](contesto.md), che cambiano ciò che una policy vede. È tutto nell'audit. Una policy che non guarda `harmless` ignora i secondi.

## Eccezioni

Una violazione che ora non si può correggere si può accettare fino a un giorno, dicendo perché.

```sh
chark policy check SCAN_ID
# deny  company (server): CVE-2026-1234 is known to be exploited
chark exception add company "CVE-2026-1234 is known to be exploited" \
  --global --target web --days 30 --reason "Non raggiungibile, corretta nella release di marzo"
```

- Vale per quel messaggio, intero, di quella policy. Se il messaggio cambia, per esempio perché cita una nuova versione, la violazione conta di nuovo.
- Dura al massimo un anno. Poi la violazione torna a contare da sola.
- La violazione si vede ancora, come `accepted`, con chi l'ha accettata, perché e fino a quando.
- Per le policy del progetto basta un `project-admin`. Per quelle del server (`--global`) serve un `security-admin`: chi deve rispettare una regola non può esentarsi da solo.
- Togliere una policy toglie le sue eccezioni. `chark exception list` mostra anche quelle scadute.

Un messaggio stabile rende utili le eccezioni: nomina la vulnerabilità e il componente, non un conteggio o una data.

## Un errore non è mai un'approvazione

| Cosa succede | Codice di uscita |
|---|:-:|
| Nessuna policy nega | `0` |
| Una policy nega | `1` |
| Non ci sono policy, una è in errore o impiega più di 10 secondi | `2` |

Se una policy è in errore non c'è risposta, nemmeno dalle altre. Le policy non accedono alla rete né all'ambiente del server.
