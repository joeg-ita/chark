---
title: "Avvisi sulle vulnerabilità via webhook, anche su Slack"
description: "Ricevi un messaggio in Slack o un webhook firmato quando una vulnerabilità è nuova, sfruttata o più grave in una release già scansionata."
---

# Notifiche

Un webhook avvisa una chat o un altro programma quando un target peggiora: una vulnerabilità è nuova, è ora usata negli attacchi, o la sua severità è salita. Insieme al [ricontrollo](vulnerabilita.md#recheck), lo sai senza andare a guardare.

=== "Slack e chat compatibili"

    ```sh
    chark webhook set team-chat --format slack     # chiede l'URL
    chark webhook test team-chat
    ```

    ```text
    Web shop / checkout: 1 vulnerability to look at
    • CVE-2021-44228 critical, now used in attacks: org.apache.logging.log4j:log4j-core 2.14.1, fixed in 2.15.0
    chark diff 6f1c… 0b7e…
    ```

    Il messaggio è `{"text": "…"}`, accettato anche da Mattermost e altre chat.

=== "Un programma"

    ```sh
    chark webhook set tickets > secret.txt         # chiede l'URL
    chark webhook test tickets
    ```

    Il segreto della [firma](#signature) si vede solo ora.

L'URL viene chiesto, non passato come opzione, perché spesso contiene un segreto. In uno script passalo su stdin. Per cifrarlo il server ha bisogno di un [`secrets_key_file`](../operazioni/configurazione.md).

## Quando parte un messaggio { #when }

Dopo una scansione o un ricontrollo, il risultato viene confrontato con il precedente dello stesso target. `--threshold` dice cosa conta:

| Soglia | Avvisa per |
|---|---|
| `critical`, `high` (default), `medium`, `low`, `unknown` | Le vulnerabilità almeno di questa severità, quando sono nuove o quando la loro severità ci arriva. E quelle usate negli attacchi, di qualunque severità. |
| `kev` | Solo quelle usate negli attacchi. |

C'è un messaggio per ogni target cambiato. Non fanno partire nulla: la prima scansione di un target, le scansioni `--as-of` una data, le dipendenze di sviluppo, ciò che una [valutazione](vex.md) dichiara non affetto.

```sh
chark webhook set team-chat --keep-url --threshold critical     # il resto non cambia
```

## Il messaggio JSON { #json }

```json
{
  "id": "N5YJ0VJ3KQ0B2W9ZC4T8RX6M1D",
  "type": "vulnerabilities",
  "at": "2026-12-28T09:12:44Z",
  "project": {"slug": "shop", "name": "Web shop"},
  "target": "checkout",
  "scan": "0b7e…",
  "previous": "6f1c…",
  "recheck": true,
  "total": 1,
  "vulnerabilities": [
    {
      "change": "exploited",
      "id": "CVE-2021-44228",
      "severity": "critical",
      "exploited": true,
      "component": "org.apache.logging.log4j:log4j-core",
      "version": "2.14.1",
      "fixed": ["2.15.0"],
      "cause": "data"
    }
  ]
}
```

| Campo | Significato |
|---|---|
| `type` | `vulnerabilities`, oppure `test` per una prova. |
| `recheck` | L'ha trovata il server da solo. Manca dopo una scansione. |
| `change` | `new`, `exploited`, oppure `severity`, con `previousSeverity`. |
| `cause` | `data`: il componente c'era già. `components`: è stato aggiunto o aggiornato. |
| `total` | Può superare quelle elencate, che sono al massimo 100. |

### Verificare la firma { #signature }

I messaggi seguono [Standard Webhooks](https://www.standardwebhooks.com), che ha librerie per molti linguaggi. Gli header sono `webhook-id`, `webhook-timestamp` e `webhook-signature`: un HMAC-SHA256 di `id.timestamp.body`.

```python
import base64, hashlib, hmac, time

def valid(secret, headers, body):  # body: i byte ricevuti
    key = base64.b64decode(secret.removeprefix("whsec_"))
    at = headers["webhook-timestamp"]
    signed = f"{headers['webhook-id']}.{at}.".encode() + body
    want = "v1," + base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode()
    return hmac.compare_digest(want, headers["webhook-signature"]) and abs(time.time() - int(at)) < 300
```

`chark webhook set NAME --keep-url --new-secret` sostituisce subito il segreto. Il formato `slack` non ha firma.

## Consegna { #delivery }

Ogni risposta `2xx` entro 15 secondi è una consegna. Altrimenti chark riprova dopo 1 minuto, 5 e 30 minuti, 2, 6 e 12 ore, poi rinuncia. Lo stesso messaggio può arrivare due volte, con lo stesso `id`.

```sh
chark webhook deliveries team-chat
```

L'elenco ha gli ultimi 50 messaggi con l'ultimo errore; restano per 30 giorni dalla fine.

## Limiti

- Solo `https`, e solo indirizzi pubblici: per un servizio della tua rete l'amministratore aggiunge l'host a `webhooks.private_hosts`. I redirect non vengono seguiti e i proxy non vengono usati.
- Un progetto può avere 10 webhook.
- Microsoft Teams vuole un formato suo: metti in mezzo un programma o un workflow.
- Una vulnerabilità di una libreria usata da molti target manda un messaggio per ciascuno.
