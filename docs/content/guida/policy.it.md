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

Un progetto può avere 20 policy, al massimo di 256 KiB. Vengono valutate tutte.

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

## Un errore non è mai un'approvazione

| Cosa succede | Codice di uscita |
|---|:-:|
| Nessuna policy nega | `0` |
| Una policy nega | `1` |
| Il progetto non ha policy, una è in errore o impiega più di 10 secondi | `2` |

Una violazione prevale sull'errore di un'altra policy. Le policy non accedono alla rete né all'ambiente del server.
