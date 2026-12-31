---
title: "LDAP and Active Directory login for chark"
description: "Connect chark to OpenLDAP or Active Directory: people log in with their usual password, and the groups of the directory give the roles."
---

# LDAP directories

People can log in with the username and password that they have in a directory, such as OpenLDAP or Active Directory, and get their roles from its groups.

!!! abstract "What you need"
    The address of the directory, with TLS · an account that can only search · a `system-admin` **with a password** in chark, for when the directory does not answer

chark was tried with OpenLDAP. Active Directory speaks the same protocol but has not been tried yet: verify the configuration before you count on it.

## 1. Configure the server

=== "OpenLDAP"

    ```yaml title="chark-server.yml"
    auth:
      ldap:
        url: ldaps://ldap.example.com
        bind_dn: cn=chark,ou=services,dc=example,dc=com
        bind_password_file: /etc/chark/ldap-password   # or CHARK_LDAP_BIND_PASSWORD
        user_base: ou=people,dc=example,dc=com
        group_base: ou=groups,dc=example,dc=com
    ```

=== "Active Directory"

    ```yaml title="chark-server.yml"
    auth:
      ldap:
        url: ldaps://dc1.corp.example.com
        bind_dn: CN=chark,OU=Services,DC=corp,DC=example,DC=com
        bind_password_file: /etc/chark/ldap-password
        user_base: DC=corp,DC=example,DC=com
        # Not the disabled accounts.
        user_filter: (&(objectClass=user)(sAMAccountName={username})(!(userAccountControl:1.2.840.113556.1.4.803:=2)))
        username_attribute: sAMAccountName
        id_attribute: objectGUID
        group_base: DC=corp,DC=example,DC=com
        # Also the groups that contain a group of the person.
        group_filter: (&(objectClass=group)(member:1.2.840.113556.1.4.1941:={dn}))
    ```

| Key | Default | Meaning |
|---|---|---|
| `url` | | `ldaps://`, or `ldap://` with `start_tls`. Without TLS it is refused, unless the directory is on the same machine. |
| `ca_file` | | Certificate of the authority, in PEM, if the system does not know it. |
| `bind_dn`, `bind_password_file` | | The account that searches. It only needs to read. |
| `user_base`, `user_filter` | `(uid={username})` | Where and how to find the person. The filter can leave out who must not log in. |
| `username_attribute` | `uid` | The username in chark. |
| `id_attribute` | `entryUUID` | What identifies the person even if the name changes. |
| `group_base`, `group_filter` | `(member={dn})` | Where and how to find the groups of a person: `{dn}` is the whole name, `{username}` the short one. Without a base there are no groups. |
| `group_attribute` | `cn` | The name of the group. `dn` is for the whole name, if two groups have the same short one. |
| `create_users` | `false` | Makes a user, without roles of their own, of whoever the directory lets in. |
| `refresh_every` | `15m` | How often the groups of who has a session are read again. |

`chark-server config validate` checks the filters and the files, without contacting the directory.

## 2. Say who can log in

```sh
chark user create ada --ldap      # ada is the username in the directory
chark user set-ldap bob           # bob exists already: his password here is removed
```

With `create_users: true` it is not needed: narrow `user_filter` to the people who can log in, for example with `(memberOf=cn=chark,ou=groups,dc=example,dc=com)`.

## 3. Give roles to the groups

```sh
chark -p shop member set-group ldap:developers scanner
chark group set-role ldap:security security-admin
chark group list
```

The case of the names does not count. [Roles by group](../guida/progetti.md#roles-by-group) says how they add up.

## 4. Verify

```sh
chark login -u ada                # the password of the directory
chark whoami                      # groups and roles
```

## What to know

- The password goes from the client to chark and from chark to the directory. chark never keeps it nor writes it in the log.
- A username that has a password in chark never goes to the directory, so nobody there can take the place of a local administrator.
- The directory counts the wrong passwords too: ten in 15 minutes for a username is the limit of chark. If the directory locks the accounts sooner, its limit counts.
- Every 15 minutes chark looks again for who has a session: whoever is no longer found is logged out, and the groups are updated. If the directory does not answer nothing changes, and the sessions end with `auth.session_ttl`.
- While the directory is down only who has a password in chark can log in; the open sessions and the API keys work.
- A person deleted and created again has a new identity: use `chark user set-ldap` once more.
