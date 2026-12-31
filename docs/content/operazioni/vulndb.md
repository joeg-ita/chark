---
title: "Offline vulnerability database: OSV, NVD, KEV and EPSS"
description: "Keep a local copy of OSV, NVD, KEV, EPSS and EUVD in PostgreSQL, update it every day, and move it with signed snapshots to a network without Internet."
---

# Vulnerability database

The scans never ask a service about your components: they use a copy of the public databases, in the PostgreSQL of the server. [Vulnerabilities](../guida/vulnerabilita.md) explains how the sources are used.

## Load and update

```sh
chark-server vulndb update        # downloads what changed
chark-server vulndb status        # what is loaded, and from when
```

The first time it downloads about 750 MB, of which 260 from the NVD and 150 from the Linux distributions; later only what changed. A server can do it by itself:

```yaml title="chark-server.yml"
vulndb:
  update_every: 24h                    # off by default
  ecosystems: [maven, golang, pypi, npm, debian]    # by default all, but ubuntu and wolfi
```

After an update of chark that adds ecosystems, run `vulndb update`: until then the scans report them as not checked. If `ecosystems` is in your configuration file, add the new ones there. For C and C++ nothing must be added, but the NVD is needed: when chark has a new list of libraries, the next update reads all its files again.

The list has the ecosystems and the distributions that you use. `ubuntu` (1 GB to download) and `wolfi` (350 MB) are not in the default one. Without them, the scan of an image of those distributions says what to add.

Several servers on the same database share the work.

Ten minutes after the end of an update, the servers [check again the last scan of each target](../guida/vulnerabilita.md#recheck). `vulndb.recheck: false` turns it off. The first time after an upgrade of chark, or after loading the data, all the targets are checked: how many scans appear depends on what is found.

The old versions of the records are kept, for the [scans as of a past date](../guida/vulnerabilita.md#as-of): the database grows at each update that changes something.

## Mirrors and proxies

The downloads respect `HTTPS_PROXY`. Each source has its address (`osv_url`, `kev_url`, `epss_url`, `nvd_url`, `euvd_url`, `friendsofphp_url`, `rubysec_url`), which can be that of a mirror; `""` turns it off.

## Servers without the Internet

A connected server writes a signed file, the others load it:

```sh
chark-server vulndb keygen snapshot.key                      # once: snapshot.key is secret
chark-server vulndb export --key snapshot.key vulns.gz       # vulns.gz and vulns.gz.sig

# on the server without the Internet, with snapshot.key.pub
chark-server vulndb import --key snapshot.key.pub vulns.gz
```

- There are two signatures, Ed25519 and ML-DSA-65 (post-quantum), and both must be valid.
- Sources older than those of the server are skipped, unless `--force`.
- `vulndb verify` checks the file without loading it.

!!! warning "Bring the public key by another way"
    If it travels together with the snapshot, whoever changes one can change the other.
