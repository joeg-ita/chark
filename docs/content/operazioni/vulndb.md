# Vulnerability database

The scans never ask a service about your components: they use a copy of the public databases, in the PostgreSQL of the server. [Vulnerabilities](../guida/vulnerabilita.md) explains how the sources are used.

## Load and update

```sh
chark-server vulndb update        # downloads what changed
chark-server vulndb status        # what is loaded, and from when
```

The first time it downloads about 600 MB, of which 260 from the NVD; later only what changed. A server can do it by itself:

```yaml title="chark-server.yml"
vulndb:
  update_every: 24h                    # off by default
  ecosystems: [maven, golang, pypi, npm, nuget, composer, cargo, gem]
```

After an update of chark that adds ecosystems, run `vulndb update`: until then the scans report them as not checked. If `ecosystems` is in your configuration file, add the new ones there. For C and C++ nothing must be added, but the NVD is needed: when chark has a new list of libraries, the next update reads all its files again.

Several servers on the same database share the work. A new update changes nothing in the scans already done: scan again to use it.

The old versions of the records are kept, for the [scans as of a past date](../guida/vulnerabilita.md#as-of): the database grows at each update that changes something.

## Mirrors and proxies

The downloads respect `HTTPS_PROXY`. Each source has its address (`osv_url`, `kev_url`, `epss_url`, `nvd_url`, `euvd_url`), which can be that of a mirror; `""` turns it off.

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
