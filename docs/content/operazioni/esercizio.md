---
title: "Run the chark server: metrics, backup, retention, sizing"
description: "Prometheus metrics, backup and restore, retention of the scans, upgrades and measured sizing for a chark server in production."
---

# Running the server

## Health and metrics

| Address | Says |
|---|---|
| `/healthz` | The process is alive. |
| `/readyz` | It can work: the database answers. |
| `/metrics` | Prometheus metrics, on the separate address `metrics_listen`. |

```yaml title="chark-server.yml"
metrics_listen: 127.0.0.1:9090        # without authentication: keep it on an internal network
```

| Metric | What to watch |
|---|---|
| `chark_scans_queued`, `chark_scans_running` | A queue that does not empty: more `scan.workers`, or another server. |
| `chark_scans_total`, `chark_scan_duration_seconds` | Failed scans, and longer ones than usual. |
| `chark_scans_expired_total` | Scans deleted by the retention. |
| `chark_rechecks_total` | Results [checked again](../guida/vulnerabilita.md#recheck): `changed`, `unchanged`, `failed`. |
| `chark_webhook_deliveries_total` | Messages to the [webhooks](../guida/notifiche.md): `delivered`, `retried`, `failed`. |
| `chark_http_requests_total`, `chark_http_request_duration_seconds` | Errors and slowness of the API. |
| `chark_database_up` | `0`: the database does not answer. |
| `chark_build_info`, `chark_goroutines`, `chark_memory_bytes` | Version and state of the process. |

The labels never have names of projects, users or targets.

## Disk and memory

- `uploads.max_total` limits only the uploads that wait. Each worker can also use `scan.max_total_bytes` for an upload, or about twice `git.max_size` for a clone.
- Each scan has its own process, of at most `scan.max_memory`: give the machine that memory for each worker, plus 512 MB for the server. A scan over the limit fails, and says so; so does one that the system stops because the memory is over.
- The artifact is deleted at the end of the scan. The graphs stay in PostgreSQL: limit them with [`--retention-days`](../guida/progetti.md).

### How much it can do { #capacity }

Measured on a laptop of 2017 with two cores (Intel i5-7200U), 8 GB of memory, and PostgreSQL on the same machine:

| Artifact | Time of a scan, one worker | Result in the database |
|---|---|---|
| `go.mod` of chark | 0.1 s | 4 kB |
| Alpine image, 8 MB | 0.2 s | 3 kB |
| Go program, 59 MB | 0.7 s | 10 kB |
| Python image on Debian, 128 MB | 2.6 s | 43 kB |
| Jenkins, 54 MB with its Java libraries | 4.1 s | 26 kB |

- **Scans**: a mix of the five in equal parts makes about 2,100 scans per hour with one worker, and 2,200 with two. A scan already uses more than one core: add workers only where there are more cores.
- **Memory**: the process of a scan used less than 100 MB, the server 170 MB. Applications with many more dependencies need more.
- **Database**: 300 MB for the vulnerabilities of five ecosystems, then about 20 kB for each scan of this mix. With 20,000 scans it was 700 MB; `pg_dump -Fc` took 45 seconds and `pg_restore -j 2` 22 seconds.

To measure your machine with your artifacts, start a **test** server and run `go run ./cmd/chark-load -h` in the repository: it creates projects and fills the queue.

## Many projects { #quotas }

The projects take turns: a free worker takes a scan of the project that has fewer running, and among equals of the one that has been waiting for longer. Who asks for a hundred scans does not stop who asks for one.

| Key | Limits, for each project |
|---|---|
| `scan.project_queue` | The scans that wait: 50 of the 100 of `scan.queue`. |
| `uploads.project_total` | The size of its uploads, waiting or being scanned: 10 of the 20 GiB of `uploads.max_total`. |
| `scan.project_workers` | The scans at once, on all the servers together. No limit by default: free workers would do nothing. |

Over a limit, a new scan gets `429` with `Retry-After`, and the message says if the queue of everybody or that of the project is full.

## Several servers

They need the same database, the same `data_dir` (a shared filesystem) and the same `secrets_key_file`. Any of them can receive a request or run a scan.

## Backup

| What | Why |
|---|---|
| The database, with `pg_dump` | Projects, users, scans, audit and vulnerability data. |
| `secrets_key_file`, somewhere else | Without it the git tokens in the backup cannot be read. With it, whoever has the backup can. |
| `chark-server.yml` and its files | Configuration, profiles, secret of the OIDC client, password for the directory. |

`data_dir` has only work in progress.

## Stop and upgrade

With `SIGTERM` the server stops accepting requests and gives the scans in progress 20 seconds; the others go back to the queue.

The schema of the database is updated when the new version starts, or before with `chark-server migrate`. A server refuses a database newer than itself, so **take a backup first**: to go back you have to restore it.

## When something goes wrong

| Problem | What to do |
|---|---|
| Nobody can log in | `chark-server admin reset-password USER`, on the machine of the server. |
| No administrator left | `chark-server admin create USER`. |
| A scan does not find vulnerabilities | `chark-server vulndb status`: are the data of that ecosystem there? |
| A clone is refused | The host has a private address: add it to `git.private_hosts`. With an internal authority, set `SSL_CERT_FILE`. |
| A key has leaked | `chark key revoke KEY_ID`, then `chark audit -p PROJECT`. |
