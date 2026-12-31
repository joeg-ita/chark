---
title: "Web interface for SBOM, vulnerabilities and crypto"
description: "Read scans, vulnerabilities, the post-quantum plan and policy results in the browser, search all projects and accept exceptions, without the command line."
---

# Web interface

The server has pages for the browser at `/ui/`: `https://chark.example.com/ui/`. They show the results to who does not use the command line.

![The vulnerabilities of a scan: severity, component, version that fixes them](../assets/ui/vulnerabilities.png)

| Page | What you do there |
|---|---|
| Projects | Targets, scans, policies, exceptions and members of the projects that you can see. |
| A scan | Vulnerabilities, components, cryptography, post-quantum plan, outcome of the [policies](policy.md), download of the reports. |
| Search | [Components, vulnerabilities and cryptography](ricerca.md) in every project. |
| Trust | [Who trusts whom](fiducia.md): shared keys, certificates, and the order in which to replace them. |
| Policies | Those of the server. |
| Users, Groups, Audit | For the administrators. |

You log in with the same password, or that of the [directory](../integrazioni/ldap.md). The roles are the same: what you cannot do has no button, and in any case the server refuses it.

![The login page](../assets/ui/login.png)

With a git repository or a container image a scan can start from here. Files and directories are sent with [`chark scan`](scansioni.md). The API keys, the VEX and [context](contesto.md) documents, the webhooks and the git credentials are managed with the command line.

## The post-quantum plan

In a scan, **Post-quantum** says what to migrate, until when and to what. The dates come from the [profiles](post-quantum.md). The column **Declared** is what the project says of [its cryptography](contesto.md); after a change, reload the page.

**Upgrades** shows what would change with [other versions](simulazione.md) of the components, and suggests which.

![The post-quantum plan of a scan](../assets/ui/quantum.png)

## Accept a violation

In a scan, **Policies** lists the violations. **Accept…** asks why, for how many days and for which target, and adds an [exception](policy.md#exceptions). The violation stays in the list, as `excepted`.

![The outcome of the policies, with an accepted violation](../assets/ui/policy.png)

The **Exceptions** of the project shows them all, with the reason and the day when they end. **Remove** makes the violation count again.

![The exceptions of a project](../assets/ui/exceptions.png)

## The identity provider { #oidc }

To log in with the [OIDC provider](../integrazioni/oidc.md) the server must know its own address:

```yaml title="chark-server.yml"
web:
  public_url: https://chark.example.com
```

At the provider, add `https://chark.example.com/ui/oidc` to the redirect addresses of the client. Without `public_url` the login page asks only for a password.

## What to know

- **It needs `https`**. The browser keeps the session only from a secure address, or from the machine of the server itself (`localhost`).
- The session is in a cookie that the scripts of the page cannot read, and requests of other sites are refused. It lasts as long as that of the command line, 12 hours.
- The pages load nothing from other sites: they also work without the internet.
- `web.enabled: false` turns them off. The API and the command line stay the same.
