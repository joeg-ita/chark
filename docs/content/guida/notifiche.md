---
title: "Vulnerability alerts by webhook, Slack included"
description: "Get a message in Slack or a signed webhook when a vulnerability is new, is exploited or gets more severe in a release that you scanned already."
---

# Notifications

A webhook tells a chat or another program when a target gets worse: a vulnerability is new, is now used in attacks, or its severity went up. Together with the [recheck](vulnerabilita.md#recheck), you know about it without looking.

=== "Slack and compatible chats"

    ```sh
    chark webhook set team-chat --format slack     # asks for the URL
    chark webhook test team-chat
    ```

    ```text
    Web shop / checkout: 1 vulnerability to look at
    • CVE-2021-44228 critical, now used in attacks: org.apache.logging.log4j:log4j-core 2.14.1, fixed in 2.15.0
    chark diff 6f1c… 0b7e…
    ```

    The message is `{"text": "…"}`, which Mattermost and other chats accept too.

=== "A program"

    ```sh
    chark webhook set tickets > secret.txt         # asks for the URL
    chark webhook test tickets
    ```

    The secret of the [signature](#signature) is shown only now.

The URL is asked, not given as an option, because it often contains a secret. In a script pass it on stdin. The server needs a [`secrets_key_file`](../operazioni/configurazione.md) to encrypt it.

## When a message is sent { #when }

After a scan or a recheck, the result is compared with the previous one of the same target. `--threshold` says what matters:

| Threshold | Tells about |
|---|---|
| `critical`, `high` (default), `medium`, `low`, `unknown` | Vulnerabilities at least this severe, when they are new or when their severity gets there. And those used in attacks, whatever the severity. |
| `kev` | Only those used in attacks. |

There is one message for each target that changed. These say nothing: the first scan of a target, scans `--as-of` a date, development dependencies, what an [assessment](vex.md) says is not affected.

```sh
chark webhook set team-chat --keep-url --threshold critical     # the rest stays as it is
```

## The JSON message { #json }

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

| Field | Meaning |
|---|---|
| `type` | `vulnerabilities`, or `test` for a trial. |
| `recheck` | The server found it by itself. Missing after a scan. |
| `change` | `new`, `exploited`, or `severity`, with `previousSeverity`. |
| `cause` | `data`: the component was already there. `components`: it was added or updated. |
| `total` | Can be more than those listed, which are 100 at most. |

### Verify the signature { #signature }

The messages follow [Standard Webhooks](https://www.standardwebhooks.com), which has libraries for many languages. The headers are `webhook-id`, `webhook-timestamp` and `webhook-signature`: an HMAC-SHA256 of `id.timestamp.body`.

```python
import base64, hashlib, hmac, time

def valid(secret, headers, body):  # body: the bytes received
    key = base64.b64decode(secret.removeprefix("whsec_"))
    at = headers["webhook-timestamp"]
    signed = f"{headers['webhook-id']}.{at}.".encode() + body
    want = "v1," + base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode()
    return hmac.compare_digest(want, headers["webhook-signature"]) and abs(time.time() - int(at)) < 300
```

`chark webhook set NAME --keep-url --new-secret` replaces the secret at once. The format `slack` has no signature.

## Delivery { #delivery }

Any `2xx` answer within 15 seconds is a delivery. Otherwise chark tries again after 1 minute, 5 and 30 minutes, 2, 6 and 12 hours, then gives up. The same message can arrive twice, with the same `id`.

```sh
chark webhook deliveries team-chat
```

The list has the last 50 messages with the last error; they are kept for 30 days after they end.

## Limits

- Only `https`, and only public addresses: for a service in your network the administrator adds its host to `webhooks.private_hosts`. Redirects are not followed and proxies are not used.
- A project can have 10 webhooks.
- Microsoft Teams wants a format of its own: put a program or a workflow in between.
- A vulnerability of a library used by many targets sends a message for each of them.
