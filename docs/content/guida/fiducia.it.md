---
title: "Inventario di certificati e chiavi: chi si fida di chi"
description: "Mappa i certificati e le chiavi condivisi dalle tue applicazioni, trova le chiavi private in più posti e ottieni l'ordine in cui sostituirle."
---

# Chi si fida di chi

Una chiave non si può sostituire da soli: chi verifica le sue firme deve prima conoscere quella nuova. `chark trust` unisce i certificati e le chiavi dell'ultimo risultato di ogni target che puoi vedere, e dice quali target dipendono l'uno dall'altro e in quale ordine cambiarli. Non scansiona nulla.

```console
$ chark trust
GROUP 1: the same private key is in more targets
KEY                         ALGORITHM  QUANTUM     EXPIRES     SIGNED BY           PRIVATE KEY IN                ALSO IN
Acme Root 1f8ad9e7          EC-P-256   vulnerable  2040-05-06  -                   acme/authority, acme/service  acme/client
shop.acme.example 6b30ae86  EC-P-256   vulnerable  2040-05-06  Acme Root 1f8ad9e7  acme/service                  -

STEP  ACTION   KEYS                        WHERE
1     accept   Acme Root 1f8ad9e7          acme/client
2     replace  Acme Root 1f8ad9e7          acme/authority, acme/service
3     replace  shop.acme.example 6b30ae86  acme/service
4     retire   Acme Root 1f8ad9e7          acme/client
```

Qui `client` si fida dell'autorità di Acme, e `service` ha un suo certificato. `service` ha anche una copia della chiave privata dell'autorità: chi la prende può firmare certificati per tutti.

## I gruppi { #groups }

Un gruppo è un insieme di chiavi che dipendono l'una dall'altra: un'autorità, quelle sotto di lei, i certificati che hanno firmato. La stessa chiave in più target è una chiave sola. Per primi vengono i gruppi con una chiave privata in più di un target.

| Colonna | Significato |
|---|---|
| `KEY` | Il nome nel certificato e l'inizio dello SHA-256 della chiave pubblica. |
| `QUANTUM` | Che cosa significa per la chiave un [computer quantistico](post-quantum.md#verdicts). |
| `EXPIRES` | Quando scade il suo ultimo certificato. |
| `SIGNED BY` | Di chi è la chiave che l'ha firmato. `(by name)` significa che corrispondono solo i nomi: chark non ha potuto verificare la firma. |
| `PRIVATE KEY IN` | I target che possono usarla per firmare o rispondere. |
| `ALSO IN` | Quelli che hanno solo il certificato o la chiave pubblica. |

```sh
chark trust shop                       # solo i gruppi con una chiave di questo progetto
chark trust --fingerprint 1f8ad9e7…    # di un certificato o di una chiave, lo SHA-256 intero
chark trust --all                      # anche dove non c'è nulla da coordinare
```

Senza `--all` questi sono solo contati: le chiavi di un solo target, e le autorità pubbliche presenti in più target, se nelle scansioni non c'è nulla che hanno firmato. I file dei [test](scansioni.md) sono esclusi.

## L'ordine { #order }

C'è se un computer quantistico rompe alcune delle chiavi, o se sono già deboli.

| Azione | Che cosa fare in quei target |
|---|---|
| `accept` | Supportare il nuovo algoritmo, e fidarsi delle chiavi nuove accanto alle vecchie. |
| `replace` | Cominciare a usare la nuova chiave e il suo certificato: prima le autorità, poi ciò che firmano. |
| `retire` | Smettere di fidarsi delle chiavi vecchie. Fino ad allora chi ne rompe una può ancora firmare. |

Le chiavi nuove si possono creare in qualsiasi momento. Ciò che conta è non usarle prima che i target del primo passo le accettino.

`not known for` significa che nessun target ha la chiave privata: è in un HSM, in un gestore di segreti, presso un'autorità pubblica o dove chark non ha guardato. Qualcuno deve sapere chi la custodisce.

## Che cosa non sa { #limits }

- **Le chiavi che non sono in un file**: quelle di un HSM, di un servizio cloud o di un gestore di segreti, e i certificati scambiati in rete.
- **A che cosa serve un certificato.** Un server ha quello della sua autorità anche solo per inviarlo. chark lo conta tra chi deve accettare quello nuovo: al peggio è un controllo in più.
- **Le chiavi private cifrate**, che spesso non dicono la loro chiave pubblica. Una nota le conta.
- **Chi ha firmato, se c'è solo il nome.** Le firme RSA ed ECDSA sono verificate. Per le altre, come Ed25519 e ML-DSA, i nomi devono corrispondere a una sola autorità, altrimenti il legame non c'è. Se migliaia di certificati hanno gli stessi nomi non tutti sono verificati, e una nota conta gli altri.
- **I certificati delle scansioni più vecchie**: chark non ne registrava la chiave. Una nota dice quanti target scansionare di nuovo.
- **I progetti che non puoi vedere**: non sono né mostrati né contati. Solo `system-admin` e `auditor` hanno la mappa intera.

La pagina **Trust** dell'[interfaccia web](web.md) mostra le stesse cose, e così `GET /trust` nell'[API](api.md#routes). Per trovare una singola chiave o un certificato usa [`chark search crypto`](ricerca.md#crypto).
