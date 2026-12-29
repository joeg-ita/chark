# Web interface

The server has pages for the browser at `/ui/`: `https://chark.example.com/ui/`. They show the results to who does not use the command line.

| Page | What you do there |
|---|---|
| Projects | Targets, scans, policies, exceptions and members of the projects that you can see. |
| A scan | Vulnerabilities, components, cryptography, post-quantum plan, outcome of the [policies](policy.md), download of the reports. |
| Search | [Components and vulnerabilities](ricerca.md) in every project. |
| Policies | Those of the server. |
| Users, Groups, Audit | For the administrators. |

You log in with the same password, or that of the [directory](../integrazioni/ldap.md). The roles are the same: what you cannot do has no button, and in any case the server refuses it.

With a git repository or a container image a scan can start from here. Files and directories are sent with [`chark scan`](scansioni.md). The API keys, the VEX documents, the webhooks and the git credentials are managed with the command line.

## Accept a violation

In a scan, **Policies** lists the violations. **Accept…** asks why, for how many days and for which target, and adds an [exception](policy.md#exceptions).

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
