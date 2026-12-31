---
title: "Certificate and key inventory: who trusts whom"
description: "Map the certificates and keys shared by your applications, find private keys in more than one place, and get the order in which to replace them."
---

# Who trusts whom

A key cannot be replaced by one team alone: who checks its signatures must know the new one first. `chark trust` joins the certificates and the keys in the last result of every target that you can see, and says which targets depend on each other and in which order to change them. It does not scan anything.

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

Here `client` trusts the authority of Acme, and `service` has a certificate of it. `service` also has a copy of the private key of the authority: whoever takes it can sign certificates for everybody.

## The groups { #groups }

A group is a set of keys that depend on each other: an authority, those below it, the certificates that they signed. The same key in more targets is one key. First come the groups with a private key in more than one target.

| Column | Meaning |
|---|---|
| `KEY` | The name in the certificate, and the beginning of the SHA-256 of the public key. |
| `QUANTUM` | What a [quantum computer](post-quantum.md#verdicts) means for the key. |
| `EXPIRES` | When its last certificate does. |
| `SIGNED BY` | Whose key signed it. `(by name)` means that only the names correspond: chark could not check the signature. |
| `PRIVATE KEY IN` | The targets that can sign, or answer, with it. |
| `ALSO IN` | Those that have only the certificate or the public key. |

```sh
chark trust shop                       # only the groups with a key of this project
chark trust --fingerprint 1f8ad9e7…    # that of a certificate or of a key, the whole SHA-256
chark trust --all                      # also what has nothing to coordinate
```

Without `--all` these are only counted: the keys of a single target, and the public authorities that more targets have, if nothing that they signed is in the scans. The files of the [tests](scansioni.md) are left out.

## The order { #order }

It is there if a quantum computer breaks some of the keys, or if they are weak already.

| Action | What to do in those targets |
|---|---|
| `accept` | Support the new algorithm, and trust the new keys next to the old ones. |
| `replace` | Start using the new key and its certificate: first the authorities, then what they sign. |
| `retire` | Stop trusting the old keys. Until then who breaks one can still sign with it. |

The new keys can be made at any time. What matters is not to use them before the targets of the first step accept them.

`not known for` means that no target has the private key: it is in an HSM, in a secret manager, with a public authority, or where chark did not look. Somebody must know who holds it.

## What it does not know { #limits }

- **Keys that are not in files**: those of an HSM, of a cloud service or of a secret manager, and the certificates exchanged on the network.
- **What a certificate is there for.** A server has that of its authority also only to send it along. chark counts it among those that must accept the new one: at worst it is a check too many.
- **Encrypted private keys**, which often do not say their public key. A note counts them.
- **Who signed, by name only.** The signatures with RSA and ECDSA are checked. For the others, such as Ed25519 and ML-DSA, the names must correspond to a single authority, otherwise there is no link. If thousands of certificates have the same names not all are checked, and a note counts the others.
- **Certificates of older scans**: chark did not record their key. A note says how many targets to scan again.
- **Projects that you cannot see**: they are neither shown nor counted. Only `system-admin` and `auditor` have the whole map.

The page **Trust** of the [web interface](web.md) shows the same, and so does `GET /trust` in the [API](api.md#routes). To find a single key or certificate use [`chark search crypto`](ricerca.md#crypto).
