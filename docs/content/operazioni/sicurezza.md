---
title: "Security model of the chark server, and its limits"
description: "How chark opens untrusted files, isolates the scans, protects keys and tokens and prevents SSRF, and what these defences do not cover."
---

# Security model

chark opens files that nobody has checked and holds the credentials of the pipelines. These are its defences, and what they do not cover.

## Credentials

| Credential | How it is kept |
|---|---|
| Passwords | argon2id, at least 12 characters. Limited attempts: 10 for a user and 50 for an address every 15 minutes. |
| API keys | 256 random bits, of which only the hash is in the database. One project, no administrative role, always with an expiry. |
| Sessions | Random token, saved as a hash, 12 hours. A new password or a disabled user ends them. |
| Git tokens | Encrypted with AES-256-GCM and a key outside the database. The API never returns them. They are sent only to their host. |
| Webhooks | URL and signing secret, encrypted like the git tokens. The API shows only the host. |

No secret is ever in the logs, in the errors or in the audit, and no command accepts one as an option.

## The artifact is hostile

- Limits on nesting, on the size of the files and on the total bytes stop zip bombs. A `tar` with paths that go out of the directory is refused.
- chark reads the files, it never runs them. No build tool is called.
- Each scan runs in a process of its own, with a limit on the memory (`scan.max_memory`): a file that exhausts it, or that makes a plugin crash, stops that scan and not the server. The process receives the target, the options and, if needed, the token of that one git server or registry; not the password of the database, nor the key of the secrets.
- Each scan has its own temporary directory, deleted at the end.

## The network

- The API does not accept paths of the server, and only three kinds of address, all `https`: a git repository, an image of a registry and a [webhook](../guida/notifiche.md).
- Clones and webhooks connect only to public addresses. The check is on the IP at the moment of the connection, so it also covers redirects and DNS rebinding.
- `git.allowed_hosts`, `images.allowed_hosts` and `webhooks.allowed_hosts` limit the hosts; `enabled: false` in the same sections turns them off. A registry can send to another public host for the token and the layers.
- The layers of an image are checked against their digests, and written as plain files: no links, devices or owners.
- **Webhooks send data out**: names of projects and targets, vulnerabilities and components, to the host chosen by a `project-admin`. If that is too much, limit the hosts.
- TLS 1.3 uses the hybrid key exchange X25519MLKEM768.

## The web interface

- The names in the pages come from the artifacts: they are always written as text, and the content security policy runs only the scripts of the server, with none in the page.
- The session is in a cookie that is `HttpOnly`, `Secure` and `SameSite=Strict`. With the cookie, a request that changes something is accepted only from the pages of the server.
- `web.enabled: false` turns it off.

## The configuration in the repository

A `chark.yml` in the directory to scan can come from whoever wrote that code. So `CHARK_API_KEY` is not sent to a server named only there: give the address with `CHARK_SERVER` or `--server`. The client follows no redirects, for the same reason.

## Permissions

Every route declares who can use it, and a test compares all of them with every role. Who cannot see a project gets `404`, as if it did not exist. Every change is saved together with its event in the audit log, which the database does not let anyone change.

## What it does not cover

- **The process of a scan is not a sandbox**: it has the same user of the server, and it can read the same files. It protects from what a file makes chark do by mistake, not from someone who runs code in it. The limit on the memory needs Linux.
- **External plugins are not isolated**: they have the permissions of the server, in the process of the scan.
- **Whoever administers the database** can read the results of the scans, and remove the protections of the audit log.
- **The policies** are written by the project administrators and by the `security-admin`: they have a time limit, but they use the CPU of the server.
- **`/metrics` has no authentication.**

To report a vulnerability in chark, use a private report on GitHub, as the [security policy](https://github.com/joeg-ita/chark/blob/master/SECURITY.md) says, and do not open a public issue with the details. To check that a release is authentic see [Releases](installazione.md#releases).
