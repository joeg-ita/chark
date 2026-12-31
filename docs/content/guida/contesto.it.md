---
title: "Priorità della migrazione: harvest now, decrypt later"
description: "Dichiara per quanto i dati devono restare segreti e quali hash non proteggono nulla: il piano post-quantum mette per primo ciò che è già in ritardo."
---

# Che cosa protegge la tua crittografia

chark vede che il codice calcola un MD5. Non può sapere se quell'MD5 dà il nome ai file di una cache o controlla una firma, né per quanti anni ciò che cifri deve restare segreto. Lo dici una volta, con un motivo e una scadenza, e il piano comincia da ciò che è urgente.

```yaml title="context.yml"
statements:
  - asset: MD5
    paths: [internal/cache/**]
    purpose: identifier
    reason: names of the files in the cache
    expires: 2027-12-31
  - asset: RSA
    paths: [billing/**]
    lifetime: 15y
    exposure: internet
    reason: invoices are kept for ten years, and five more in court
    expires: 2027-12-31
```

```console
$ chark context set main context.yml
$ chark report SCAN_ID -f pqc
MIGRATION PLAN

public key: Find what the keys are for: ML-KEM-768 to establish keys, ML-DSA-65 to sign
    app  deprecated after 2030-12-31, ends 2035-12-31  RSA-2048  late: what it protects today must stay secret beyond the deadline; exposed: internet

DECLARED TO PROTECT NOTHING (it is still not what the profiles ask for)

hash: Replace the hash functions with SHA-256
    app  disallowed  MD5

DECLARED BY THE PROJECT
DOCUMENT  ASSET  PATHS              WHAT                      EXPIRES     STATE             REASON
main      MD5    internal/cache/**  identifier                2027-12-31  applied to 1 use  names of the files in the cache
main      RSA    billing/**         secret for 15y, internet  2027-12-31  applied to 1 use  invoices are kept for ten years, and five more in court
```

RSA è già in ritardo: il termine è il 2035, ma chi registra oggi una fattura non deve poterla leggere prima del 2041.

Le dichiarazioni valgono ogni volta che si legge un risultato, quindi anche per le scansioni già fatte: non serve scansionare di nuovo. I risultati salvati non cambiano.

## Una dichiarazione { #statement }

| Chiave | Significato |
|---|---|
| `asset` | Il nome o la famiglia di un algoritmo, come `MD5` o `RSA`; un protocollo, un certificato o una chiave. `*` è qualsiasi testo. Un certificato e una chiave corrispondono anche per il loro algoritmo. |
| `paths` | I file in cui vale, con i pattern di [`--exclude`](scansioni.md). `**` è ogni file. |
| `target` | Solo per questo target. Se manca, per tutti quelli del progetto. |
| `purpose` | Perché non protegge nulla: vedi sotto. |
| `lifetime` | Per quanto deve restare segreto ciò che protegge: `15y`, `18m`. |
| `exposure` | Chi può raggiungerlo: `internet`, `internal`, `offline`. |
| `reason` | Obbligatorio. È in ogni report. |
| `expires` | Obbligatorio. L'ultimo giorno in cui la dichiarazione vale. |

Una dichiarazione ha un `purpose`, oppure `lifetime`, `exposure` o entrambi.

| `purpose` | Quando |
|---|---|
| `checksum` | Trova gli errori, non gli attacchi. Solo per un hash. |
| `identifier` | Dà un nome a qualcosa. Solo per un hash. |
| `unused` | Quel codice non viene mai eseguito. |
| `test` | Serve solo ai test, in una directory che chark non riconosce. |

## Che cosa cambia { #effects }

- **Ciò che non protegge nulla** va in fondo al piano. Per `chark diff` non è più una regressione, ma lo è lo stesso algoritmo in un file fuori da `paths`.
- **`lifetime`** sposta la data: il termine del profilo meno la vita dei dati. Se quel giorno è passato il passo è `late` e viene per primo. Vale per lo scambio di chiavi, la cifratura a chiave pubblica, i protocolli e le chiavi. Non per le firme, che devono reggere solo quando si verificano.
- **`exposure`** decide tra due passi con lo stesso stato e la stessa data.

Il verdetto non cambia mai: un MD5 `disallowed` resta tale. È una [policy](policy.md) a decidere se credere alla dichiarazione:

```rego
names[id] := name if some {"id": id, "name": name} in input.cryptoAssets

deny contains msg if {
	some asset in input.pqc.assets
	asset.status == "disallowed"
	not asset.harmless
	msg := sprintf("%s is not allowed any more", [names[asset.asset]])
}
```

`harmless` è vero solo se ogni uso dell'algoritmo nel target è dichiarato così. `input.pqc.context` ha le dichiarazioni. Se due non concordano, vale quella che dice che qualcosa è protetto.

## Quando una dichiarazione non vale { #states }

Ogni report le elenca tutte, con il loro stato:

| `STATE` | Significato |
|---|---|
| `applied to 3 uses` | Vale. |
| `matches nothing` | Nessun uso ha quel nome in quei file: il codice è cambiato, o il nome è sbagliato. |
| `not for this asset: …` | `checksum` o `identifier` per qualcosa che non è un hash. |
| `expired` | Controlla che sia ancora vera, poi cambia `expires`. |

## Chi può scriverle { #trust }

I documenti sono sul server, non nel repository: cambiare il codice non basta per dichiararlo innocuo. Li scrive solo un `project-admin`, e l'audit dice chi e quando. Un progetto può avere 20 documenti di 200 dichiarazioni ciascuno.

!!! warning "Una dichiarazione riguarda i file, non le righe"
    Un nuovo MD5 in un file sotto `internal/cache/**` è coperto dalla stessa dichiarazione, qualunque sia il suo scopo. Tieni `paths` stretto ed `expires` vicino.

chark non controlla che una dichiarazione sia vera: la mostra soltanto, con il nome del documento e il motivo. I comandi sono nel [riferimento](cli.md#policies), le rotte nell'[API](api.md#routes).
