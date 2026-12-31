---
title: "OIDC single sign-on for chark with an identity provider"
description: "Let people log in to chark with the identity provider of the company, map its groups to roles, and keep API keys for the pipelines."
---

# OIDC identity providers

People can log in with the identity provider of the company instead of a password kept by chark. The pipelines keep using API keys.

!!! abstract "What you need"
    An OpenID Connect provider · the server able to reach it · a `system-admin` **with a password**, for when the provider does not answer

chark follows the standard and was tried with [Dex](https://dexidp.io/). Keycloak, Entra ID, Google and Okta speak the same protocol but have not been tried yet.

## 1. Register the client

In the provider, create a client (application) of type *native* or *web* with:

| Setting | Value |
|---|---|
| Flow | Authorization code, with PKCE |
| Redirect address | `http://127.0.0.1/callback`, with any port. For the [web interface](../guida/web.md#oidc) also `https://chark.example.com/ui/oidc` |
| Scopes | `openid`, `profile`, `email` |

If the provider wants an exact address, choose a port: `http://127.0.0.1:18000/callback`, and set `redirect_port: 18000`.

## 2. Configure the server

```yaml title="chark-server.yml"
auth:
  oidc:
    issuer: https://id.example.com/realms/acme
    client_id: chark
    client_secret_file: /etc/chark/oidc-secret   # or CHARK_OIDC_CLIENT_SECRET; none for a public client
    username_claim: preferred_username
```

| Key | Default | Meaning |
|---|---|---|
| `issuer` | | Address of the provider, `https`. Without it, only passwords. |
| `client_id`, `client_secret_file` | | Those of the client. The secret is not accepted in the file. |
| `username_claim` | `preferred_username` | The claim compared with the usernames at the first login. `email` works only if the provider says that it is verified. |
| `groups_claim` | | The claim with the groups of the person, e.g. `groups` or `realm_access.roles`. Empty: ignored. |
| `scopes` | `[profile, email]` | Besides `openid`. |
| `create_users` | `false` | Makes a user, without roles, of whoever the provider lets in. |
| `redirect_port` | `0` | Port of the redirect address; 0 is any. |

!!! danger "`create_users`"
    Turn it on only with a provider that has just your own people. With a public one, anybody could become a user.

## 3. Say who can log in

```sh
chark user create ada --oidc      # ada is the name that the provider gives
chark user set-oidc bob           # bob exists already: he loses his password here
```

## 4. Verify

```sh
chark login                       # opens the browser
chark login --no-browser          # on a machine without one
```

With `--no-browser`, open the address elsewhere. The browser ends on a page that does not open: paste its address in the terminal.

## 5. Give roles to the groups

With `groups_claim` the groups in the ID token count, and a role can be given to one instead of to each person. The names are compared as they are, upper and lower case included.

```sh
chark -p shop member set-group oidc:developers scanner
chark group set-role oidc:security security-admin
```

The groups are read at each login. If the provider does not put them in the ID token, the roles by group are lost and the log of the server says so: look for a setting such as *groups claim* or a scope to add. Entra ID gives the IDs of the groups instead of the names, and none to who is in more than 200.

## How people are recognized

The username counts only at the first login, which records the issuer and the permanent ID of the person. From then on:

- a new name at the provider changes nothing;
- nobody else can take that user, not even with the same name;
- a user with a password is never given to somebody from the provider.

A person with a new identity (the account was created again) needs `chark user set-oidc` once more.

## What to know

- Who is removed from the provider, or from a group, keeps the open session and its roles until it expires (`auth.session_ttl`, 12 hours). `chark user disable` ends it at once.
- `chark-server admin reset-password USER`, on the machine of the server, gives a password back to anybody.
