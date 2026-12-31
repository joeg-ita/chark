---
title: "Riferimento della configurazione: chark-server.yml"
description: "Ogni chiave di chark-server.yml e chark.yml con il valore predefinito: limiti, coda, autenticazione, git, immagini, dati sulle vulnerabilità e plugin."
---

# Configurazione

Una chiave sconosciuta è sempre un errore, in entrambi i file.

## Server { #server }

`chark-server.yml`, come lo scrive `chark-server config init`. I valori sono quelli predefiniti. Il file è quello di `-c`, poi di `CHARK_SERVER_CONFIG`, poi quello nella directory corrente.

```yaml title="chark-server.yml"
# chark-server configuration. Every key is optional: the values shown are the defaults.
listen: 127.0.0.1:8080
tls: {cert: "", key: ""}    # required to listen on other addresses, unless insecure_http
insecure_http: false        # plain HTTP behind a reverse proxy that handles TLS
metrics_listen: ""          # address of /metrics for Prometheus, without authentication (e.g. 127.0.0.1:9090)
trusted_proxies: []         # networks whose X-Forwarded-For is believed (e.g. [10.0.0.0/8])

database:
  url_file: ""              # file with the PostgreSQL URL; or set CHARK_DATABASE_URL
  max_conns: 10

auth:
  session_ttl: 12h
  api_key_default_ttl: 2160h  # 90 days
  api_key_max_ttl: 8760h      # one year
  oidc:                       # people log in with an identity provider, besides the passwords
    issuer: ""                # e.g. https://id.example.com/realms/acme; none if empty
    client_id: ""             # register http://127.0.0.1/callback as redirect address, with any port
    client_secret_file: ""    # or set CHARK_OIDC_CLIENT_SECRET; neither for a public client
    username_claim: preferred_username  # or email, if the provider says that it is verified
    groups_claim: ""          # claim with the groups of the person, e.g. groups or realm_access.roles
    scopes: [profile, email]  # besides openid; some providers want one for the groups
    create_users: false       # true: whoever the provider lets in becomes a user, without roles
    redirect_port: 0          # port of the redirect address, if the provider wants a fixed one
  ldap:                       # people log in with the password that they have in a directory
    url: ""                   # e.g. ldaps://ldap.example.com; none if empty
    start_tls: false          # for ldap://, that is refused without it
    ca_file: ""               # PEM of the authority, if it is not one of the system
    bind_dn: ""               # account that searches, read only; empty = anonymous
    bind_password_file: ""    # or set CHARK_LDAP_BIND_PASSWORD
    user_base: ""             # e.g. ou=people,dc=example,dc=com
    user_filter: (uid={username})  # Active Directory: (&(objectClass=user)(sAMAccountName={username}))
    username_attribute: uid   # Active Directory: sAMAccountName
    id_attribute: entryUUID   # what does not change with the name; Active Directory: objectGUID
    group_base: ""            # e.g. ou=groups,dc=example,dc=com; the groups are ignored if empty
    group_filter: (member={dn})    # or (memberUid={username})
    group_attribute: cn       # name of the group; dn for the whole name
    create_users: false       # true: whoever the directory lets in becomes a user, without roles
    refresh_every: 15m        # who has a session: reads the groups again, and logs out who is gone; 0s = never

data_dir: /var/lib/chark    # pending uploads and working files; shared by the servers of a database
secrets_key_file: ""        # key for the git credentials and the webhooks of the projects: openssl rand -hex 32

uploads:
  max_size: 2GiB
  max_total: 20GiB          # disk space for the uploads waiting for a scan
  project_total: 10GiB      # the part of it for a project (0 = all)

scan:
  workers: 2                # scans run at once by this server
  queue: 100                # scans that can wait
  project_workers: 0        # scans of a project run at once, by all the servers (0 = no limit): the projects take turns anyway
  project_queue: 50         # scans of a project that can wait (0 = no limit)
  timeout: 30m              # longest duration of a scan, clone included
  isolate: true             # each scan in a process of its own, without the database and the secrets
  max_memory: 2GiB          # of that process: a scan that needs more fails, the server goes on
  parallelism: 0            # files analyzed at once in a scan (0 = number of CPUs)
  max_depth: 8              # nesting of archives; projects can only lower it
  max_file_size: 512MiB
  max_nested_size: 1GiB
  max_total_bytes: 8GiB
  exclude: [.git, .hg, .svn]
  archive_extensions: []
  mark_tests: true          # what is only in the directories of the tests does not count for --fail-on

# Scans of remote repositories, https only. Private addresses are refused.
git:
  enabled: true
  allowed_hosts: []         # if not empty, the only hosts allowed (e.g. [github.com])
  private_hosts: []         # hosts that can have a private address (e.g. [git.corp.example])
  max_size: 2GiB            # of a clone

# Images of containers in a registry, https only. Private addresses are refused.
images:
  enabled: true
  allowed_hosts: []         # if not empty, the only registries allowed (e.g. [docker.io, ghcr.io])
  private_hosts: []         # registries that can have a private address (e.g. [registry.corp.example])
  max_size: 2GiB            # of the compressed layers

# Messages to the services chosen by the projects, https only. Private addresses are refused.
webhooks:
  enabled: true             # they also need secrets_key_file
  allowed_hosts: []         # if not empty, the only hosts allowed (e.g. [hooks.slack.com])
  private_hosts: []         # hosts that can have a private address (e.g. [chat.corp.example])

# Pages for the browser, at /ui/.
web:
  enabled: true
  public_url: ""            # e.g. https://chark.example.com; only to log in there with the identity provider

# Public databases of vulnerabilities, copied in the database. The scans never use the network.
vulndb:
  update_every: 0s          # e.g. 24h; 0s = only with chark-server vulndb update
  recheck: true             # after an update, compares again the last scan of each target
  ecosystems: [maven, golang, pypi, npm, nuget, composer, cargo, gem, pub, hex, swift, github, debian, alpine, redhat, rocky, almalinux]
                            # also ubuntu (1 GB to download) and wolfi (350 MB)
  # The addresses can be those of a mirror; "" turns a source off.
  osv_url: https://osv-vulnerabilities.storage.googleapis.com
  kev_url: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  epss_url: https://epss.empiricalsecurity.com/epss_scores-current.csv.gz
  nvd_url: https://nvd.nist.gov/feeds/json/cve/2.0   # vulnerabilities of C and C++; severity and CWE that the advisories do not say
  euvd_url: https://euvdservices.enisa.europa.eu/api/dump/cve-euvd-mapping   # European identifiers
  # Advisories of two communities, for PHP and Ruby.
  friendsofphp_url: https://codeload.github.com/FriendsOfPHP/security-advisories/zip/refs/heads/master
  rubysec_url: https://codeload.github.com/rubysec/ruby-advisory-db/zip/refs/heads/master

# plugins.<name>: enabled plus the plugin's own options. For example:
#   java: {groups: {"acme-*": com.acme}}   # groupId of the jars without Maven metadata
#   java: {central_lookup: true}           # looks for them by SHA-1 on Maven Central: uses the network
#   npm: {include_dev: false}              # default true: devDependencies have the scope "excluded"
#   cyclonedx: {spec_version: "1.6"}
# A plugin can be a program of its own. It runs with the permissions of the server: use one that
# you trust, in a file that only the administrator can change.
#   composer: {external: {command: /opt/chark/chark-plugin-composer, sha256: <sha256sum of the file>}}
plugins: {}
```

L'URL del database non è ammesso qui, perché può contenere una password: usa `url_file` o `CHARK_DATABASE_URL`. Le opzioni dei plugin sono in [Plugin incorporati](../plugins/index.md).

## Client { #client }

`chark.yml`, come lo scrive `chark config init`. Viene cercato nella directory corrente, poi in `~/.config/chark/`.

```yaml title="chark.yml"
# chark configuration. Every key is optional.
# server: https://chark.example.com   # or --server, or CHARK_SERVER
# project: web                        # or --project, or CHARK_PROJECT

# Paths of a directory that are not sent to the server, as globs: a name at any level, or
# "dir/**" for everything under dir. The project can exclude more.
exclude: [.git, .hg, .svn]

# No credentials here: use "chark login", or CHARK_API_KEY together with CHARK_SERVER.
```

Un'opzione sulla riga di comando prevale sull'ambiente, che prevale sul file. Le credenziali di `chark login` sono in `~/.config/chark/credentials.json`, leggibile solo da te.
