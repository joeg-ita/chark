---
title: "OpenVEX e reachability delle vulnerabilità nei binari Go"
description: "Scarta le vulnerabilità che non ti riguardano: chark cerca le funzioni vulnerabili nei binari Go e applica i documenti OpenVEX del tuo team."
---

# Reachability e VEX

Una libreria vulnerabile nell'artefatto non significa sempre un'applicazione vulnerabile. chark prende i motivi da due parti: il binario, e le persone che conoscono il codice.

## Binari Go { #go }

Il database di Go indica le funzioni vulnerabili. chark le cerca nel binario, anche se è stripped:

| Nel binario | Valutazione |
|---|---|
| Nessuna | `not_affected`, con la giustificazione `vulnerable_code_not_present`: il linker le ha lasciate fuori. |
| Alcune | Il programma *potrebbe* chiamarle. chark non segue le chiamate. |
| L'avviso non indica funzioni | Nessuna: il confronto resta sul modulo. |

I sorgenti e gli altri linguaggi non sono coperti.

## Documenti VEX

Ciò che sanno le persone va in documenti [OpenVEX](https://openvex.dev/) 0.2.0, conservati nel progetto:

```sh
chark report SCAN_ID -f openvex-json > triage.json     # una bozza da modificare
chark vex set triage triage.json                       # aggiunge o sostituisce
chark vex list
chark vex remove triage
```

Si applicano alle scansioni che iniziano dopo: quelle già fatte non cambiano. Un progetto può avere 100 documenti, e solo un `project-admin` li modifica, perché nascondono vulnerabilità ai gate.

| `status` | Effetto |
|---|---|
| `not_affected` | Non conta nei gate. Richiede una `justification` o un `impact_statement`. |
| `fixed` | Non conta nei gate. |
| `affected`, `under_investigation` | Conta. I report lo mostrano. |

`products` può indicare l'artefatto o il componente con il purl. Un purl senza versione vale per tutte: meglio quella esatta, così un aggiornamento ripropone la domanda.

## Chi prevale

La prova nel binario batte una dichiarazione: se un documento dice `vulnerable_code_not_present` e la funzione c'è, la vulnerabilità conta e il report dice che i due non concordano.

Ciò che non è affetto resta in ogni report, con il suo motivo. Smette solo di contare per `--fail-on`, `diff` e le policy che guardano la valutazione.
