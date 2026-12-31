---
title: "Projects, roles and API keys of an SBOM server"
description: "Give each team a project, choose who can read, scan or administer it, create API keys for the pipelines, and read the audit log."
---

# Projects, roles and keys

A project contains the applications of a team, with who can see them and the rules they follow.

```sh
chark project create shop --admin bob
chark -p shop member set carol scanner
chark -p shop key create ci --role scanner
```

The project is given with `-p`, `CHARK_PROJECT` or `chark.yml`. With an API key, or if you are a member of only one, it is not needed.

## Roles in a project

| Can | `project-admin` | `scanner` | `viewer` |
|---|:-:|:-:|:-:|
| Read targets, scans, reports, policies, VEX and [context](contesto.md) documents | ✅ | ✅ | ✅ |
| Start scans, and cancel their own | ✅ | ✅ | |
| Change targets | ✅ | only added by a scan | |
| Cancel and delete any scan | ✅ | | |
| Change settings, policies, VEX and context documents | ✅ | | |
| Manage members, keys, git credentials and [webhooks](notifiche.md) | ✅ | | |

## Administrative roles

| Role | Can |
|---|---|
| `system-admin` | Everything: projects, users, roles, audit. |
| `security-admin` | Write the policies of the server and approve the exceptions; read every project. |
| `user-admin` | Create, disable and reset the users without an administrative role. It does not see the projects. |
| `auditor` | Read every project, the users and the audit log. |

Who has none sees only the projects of which they are a member. For the others a project does not exist: the answer is `404`. The last active `system-admin` cannot be removed.

## Roles by group

A role can be given to a group of the [identity provider](../integrazioni/oidc.md) or of the [LDAP directory](../integrazioni/ldap.md) instead of to each person.

```sh
chark -p shop member set-group ldap:developers scanner     # on a project
chark group set-role oidc:security security-admin          # on the server
chark whoami                                               # your groups and what they give you
```

- Whoever is in several groups, or has a role of their own too, gets the sum of them; on a project the highest counts.
- A change of role counts from the next request. The groups are read at the login and, with LDAP, every 15 minutes.
- Keep at least one `system-admin` with a password: chark refuses to remove the last one, and those by group do not count.

## API keys

For automation. A key belongs to a project, is `scanner` or `viewer`, and expires after 90 days unless `--ttl` says otherwise.

```sh
chark key create ci --ttl 720h
chark key rotate KEY_ID --grace 24h      # the old one works for one more day
chark key revoke KEY_ID                  # at once
```

The keys of a disabled user keep working, because they belong to the project: revoke them if needed.

## Settings of a project

```sh
chark project update shop \
  --exclude 'testdata/**' --disable-plugin npm --max-depth 4 --retention-days 90
```

| Setting | Effect |
|---|---|
| `--exclude` | Paths not to scan. |
| `--disable-plugin` | Plugins not to use. A project cannot turn on those that the server has off. |
| `--max-depth` | Lower nesting of archives. |
| `--retention-days` | Deletes the scans that many days after their end. |

!!! warning "Retention also applies to old scans"
    Within a minute the scans that are already older are deleted. An archived project loses nothing.

`chark project archive` makes a project read-only, `delete` removes it with everything in it.

## Audit

```sh
chark audit                  # the newest first
chark audit -p shop -n 200
```

Every change is there, with who, when and from where, together with the logins and the requests refused for lack of permission. The database refuses to change or delete the events.
