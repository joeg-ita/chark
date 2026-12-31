---
title: "HTTP API reference: scans, reports and OpenAPI 3.1"
description: "Scan with curl and read every route of the chark server: projects, scans, reports, policies and search, with the roles required and the OpenAPI document."
---

# HTTP API

The client uses only this API: whatever it does, a script can do too. The server describes it in OpenAPI 3.1, always up to date, at `/api/v1/openapi.json`.

```sh
curl -H "Authorization: Bearer $CHARK_API_KEY" https://chark.example.com/api/v1/me
```

## Scanning with curl { #curl }

```sh
API=https://chark.example.com/api/v1/projects/shop
AUTH="Authorization: Bearer $CHARK_API_KEY"

# a git repository
curl -H "$AUTH" -H 'Content-Type: application/json' $API/scans \
  -d '{"git": {"url": "https://github.com/acme/api", "ref": "main"}, "target": "api"}'

# an image of a registry
curl -H "$AUTH" -H 'Content-Type: application/json' $API/scans \
  -d '{"image": {"ref": "ghcr.io/acme/shop:1.2"}, "options": {"platform": "linux/amd64"}}'

# a file: the part "request" comes first
curl -H "$AUTH" $API/scans \
  -F 'request={"name": "shop.war", "kind": "file", "target": "shop"};type=application/json' \
  -F artifact=@shop.war

# then, until the status is "succeeded"
curl -H "$AUTH" $API/scans/SCAN_ID
curl -H "$AUTH" $API/scans/SCAN_ID/reports/cyclonedx-json -o bom.json
```

A directory is sent as a `tar.gz`, with `"kind": "directory"`.

## Conventions { #conventions }

- **Authentication**: `Authorization: Bearer`, with an API key or the token of a session.
- **Errors**: `application/problem+json` (RFC 9457), with a stable `code` for the programs and the `requestId` to look for in the log.
- **Lists**: `limit` and `cursor`; the answer has the cursor of the next page.
- **Unknown fields** in the requests are refused with `400`.
- **What you cannot see does not exist**: `404`, not `403`.
- An incompatible change will have another prefix, `/api/v2`.

## Routes { #routes }

The paths come after `/api/v1`. The role is the lowest that can use the route: `system-admin` can use all of them, `auditor` those that read. `…` is `/projects/{project}`.

### Scans

| Method | Path | What it does | Role |
|---|---|---|---|
| `GET` | `…/scans` | The scans, the newest first; `?target=`. | `viewer` |
| `POST` | `…/scans` | Starts one: `202`, with `Location`. | `scanner` |
| `GET` | `…/scans/{scan}` | State and summary. | `viewer` |
| `POST` | `…/scans/{scan}/cancel` | Cancels it. | `scanner` for one's own |
| `DELETE` | `…/scans/{scan}` | Deletes it. | `project-admin` |
| `GET` | `…/scans/{scan}/reports/{format}` | A report; `?profile=` for the post-quantum profiles. | `viewer` |
| `GET` | `…/scans/{scan}/diff/{base}` | What changed since the scan `base`. | `viewer` |
| `POST` | `…/scans/{scan}/simulate` | What [would change](simulazione.md) with other versions, `upgrades`, or with those to `suggest`. Nothing is saved. | `viewer` |
| `GET` | `…/scans/{scan}/policy` | Applies the policies of the server and of the project. | `viewer` |
| `POST` | `…/scans/{scan}/policy` | Tries a policy without saving it. | `project-admin`, `security-admin` |

### Search

They look in every project that the caller can see. See [Searching across projects](ricerca.md).

| Method | Path | What it does | Role |
|---|---|---|---|
| `GET` | `/search/components` | Who uses a component: `?name=`, `version`, `ecosystem`. | anyone, for their projects |
| `GET` | `/search/vulnerabilities` | Who has a vulnerability: `?id=`, `severity`, `exploited=true`. | anyone, for their projects |
| `GET` | `/search/crypto` | Who uses an algorithm, a certificate or a key: `?name=`, `type`, `quantum`, `fingerprint`, `library`. | anyone, for their projects |
| `GET` | `/trust` | [Who trusts whom](fiducia.md): shared keys, who signed what, in which order to replace them. `?project=`, `fingerprint`, `all=true`. | anyone, for their projects |

### Projects

| Method | Path | What it does | Role |
|---|---|---|---|
| `GET` | `/projects` | Those you can see. | logged in |
| `POST` | `/projects` | Creates one. | `system-admin` |
| `GET` | `/projects/{project}` | Data and settings. | `viewer` |
| `PATCH` | `/projects/{project}` | Changes name and settings. | `project-admin` |
| `DELETE` | `/projects/{project}` | Deletes it with everything in it. | `system-admin` |
| `POST` | `…/archive` | Makes it read-only. | `system-admin` |
| `POST` | `…/unarchive` | Makes it writable again. | `system-admin` |
| `GET` | `…/targets` | Repositories and artifacts. | `viewer` |
| `POST` | `…/targets` | Adds one. | `project-admin` |
| `GET` | `…/targets/{target}` | A target and its last scan. | `viewer` |
| `PATCH` | `…/targets/{target}` | Changes name or repository. | `project-admin` |
| `DELETE` | `…/targets/{target}` | Deletes it with its scans. | `project-admin` |
| `GET` | `…/webhooks` | The [webhooks](notifiche.md), without their URL. | `project-admin`, `auditor` |
| `PUT` | `…/webhooks/{name}` | Adds or changes one: what is not given stays. | `project-admin` |
| `DELETE` | `…/webhooks/{name}` | Removes it with its deliveries. | `project-admin` |
| `POST` | `…/webhooks/{name}/test` | Sends a trial message at once. | `project-admin` |
| `GET` | `…/webhooks/{name}/deliveries` | The last 50 messages. | `project-admin`, `auditor` |
| `GET` | `…/policies` | The policies, with their text; those of the server too. | `viewer` |
| `PUT` | `…/policies/{name}` | Adds or replaces one. | `project-admin` |
| `DELETE` | `…/policies/{name}` | Removes one, with its exceptions. | `project-admin` |
| `GET` | `…/exceptions` | The accepted violations. | `viewer` |
| `POST` | `…/exceptions` | Accepts one until a day. | `project-admin`, `security-admin` |
| `DELETE` | `…/exceptions/{exception}` | Removes one. | `project-admin`, `security-admin` |
| `GET` | `…/vex` | The VEX documents. | `viewer` |
| `GET` | `…/vex/{name}` | One, in OpenVEX. | `viewer` |
| `PUT` | `…/vex/{name}` | Adds or replaces one. | `project-admin` |
| `DELETE` | `…/vex/{name}` | Removes one. | `project-admin` |
| `GET` | `…/context` | The documents that say [what the cryptography protects](contesto.md). | `viewer` |
| `GET` | `…/context/{name}` | One, with its statements. | `viewer` |
| `PUT` | `…/context/{name}` | Adds or replaces one. | `project-admin` |
| `DELETE` | `…/context/{name}` | Removes one. | `project-admin` |

### Access to a project

| Method | Path | What it does | Role |
|---|---|---|---|
| `GET` | `…/members` | The members. | `project-admin`, `auditor` |
| `PUT` | `…/members/{user}` | Adds one or changes the role. | `project-admin` |
| `DELETE` | `…/members/{user}` | Removes one. | `project-admin` |
| `GET` | `…/groups` | The groups with a role. | `project-admin`, `auditor` |
| `PUT` | `…/groups/{group}` | Gives a role to a group: `oidc:NAME` or `ldap:NAME`. | `project-admin` |
| `DELETE` | `…/groups/{group}` | Removes it. | `project-admin` |
| `GET` | `…/keys` | The API keys, without their value. | `project-admin`, `auditor` |
| `POST` | `…/keys` | Issues one: its value is only in this answer. | `project-admin` |
| `POST` | `…/keys/{key}/rotate` | Replaces it. | `project-admin` |
| `DELETE` | `…/keys/{key}` | Revokes it. | `project-admin` |
| `GET` | `…/git-credentials` | The git hosts and registries with a token. | `project-admin`, `auditor` |
| `PUT` | `…/git-credentials/{host}` | Sets the token. | `project-admin` |
| `DELETE` | `…/git-credentials/{host}` | Removes it. | `project-admin` |

### Users and audit

| Method | Path | What it does | Role |
|---|---|---|---|
| `GET` | `/users` | The users. | `user-admin`, `auditor` |
| `POST` | `/users` | Creates one. | `user-admin` |
| `GET` | `/users/{user}` | A user. | `user-admin`, `auditor` |
| `PATCH` | `/users/{user}` | Enables or disables. | `user-admin` |
| `PUT` | `/users/{user}/password` | Resets the password. | `user-admin` |
| `PUT` | `/users/{user}/oidc` | Login with the identity provider only. | `user-admin` |
| `PUT` | `/users/{user}/ldap` | Login with the directory only. | `user-admin` |
| `PUT` | `/users/{user}/role` | Gives an administrative role. | `system-admin` |
| `DELETE` | `/users/{user}/role` | Removes it. | `system-admin` |
| `GET` | `/groups` | The groups with an administrative role. | `user-admin`, `auditor` |
| `PUT` | `/groups/{group}` | Gives one to a group. | `system-admin` |
| `DELETE` | `/groups/{group}` | Removes it. | `system-admin` |
| `GET` | `/policies` | The policies of the server. | anybody logged in |
| `PUT` | `/policies/{name}` | Adds or replaces one. | `security-admin` |
| `DELETE` | `/policies/{name}` | Removes one, with its exceptions. | `security-admin` |
| `GET` | `/audit` | The events, the newest first; `?project=`. | `auditor` |

### Session and server

| Method | Path | What it does | Role |
|---|---|---|---|
| `POST` | `/auth/login` | Opens a session with a password. | anyone |
| `GET` | `/auth/oidc` | How to log in with the provider. | anyone |
| `POST` | `/auth/oidc` | Opens a session with a code of the provider. | anyone |
| `POST` | `/auth/logout` | Ends the session. | user, not a key |
| `PUT` | `/auth/password` | Changes one's own password. | user, not a key |
| `GET` | `/me` | Identity, roles and projects. | logged in |
| `GET` | `/plugins` | Plugins and formats of the server. | logged in |
| `GET` | `/version` | Version of the server. | anyone |
| `GET` | `/openapi.json` | The OpenAPI document. | anyone |

Without the prefix there are `GET /healthz` and `GET /readyz`, open to anyone.
