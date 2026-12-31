---
title: "Install chark with Docker Compose, Kubernetes or systemd"
description: "Install the chark server with Docker Compose, with the Helm chart on Kubernetes or as a program, and verify the signature of each release."
---

# Installation

The server needs PostgreSQL 16 or later and a directory. It can run in containers or as a program on a machine.

## Releases { #releases }

The [releases](https://github.com/joeg-ita/chark/releases) have the client and the server for Linux and macOS, on amd64 and arm64, and the client for Windows. The image is `ghcr.io/joeg-ita/chark-server`.

Each release comes from the workflow of the repository, which signs with its own identity what it builds: no key to keep or to lose. With the [GitHub client](https://cli.github.com/) check it before installing:

```sh
version=0.3.0
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify chark_${version}_linux_amd64.tar.gz --repo joeg-ita/chark \
  --signer-workflow joeg-ita/chark/.github/workflows/release.yml
gh attestation verify oci://ghcr.io/joeg-ita/chark-server:$version --repo joeg-ita/chark
```

| File | What it is |
|---|---|
| `SHA256SUMS` | Digests of the archives and of the SBOMs. |
| `chark_….cdx.json`, `chark_….spdx.json` | The SBOM of the archives, written by chark itself. |
| `provenance.sigstore.json` | The signature, to check the archives without asking GitHub. |

The archives are reproducible: `scripts/release.sh v0.3.0` on the same commit, with the version of Go in `go.mod`, gives the same bytes. The licenses of the libraries are in `THIRD_PARTY_LICENSES`.

## With Docker Compose

```sh
git clone https://github.com/joeg-ita/chark.git && cd chark
export CHARK_DB_PASSWORD=$(openssl rand -hex 24)          # keep it: letters and digits only
docker compose -f deploy/compose.yml up -d --build
echo "$ADMIN_PASSWORD" | docker compose -f deploy/compose.yml exec -T server /chark-server admin create alice
```

It starts PostgreSQL and the server, on `127.0.0.1:8080` (`CHARK_PORT` changes the port). The settings are in `deploy/chark-server.yml`, where the vulnerability data are updated every day: the first download is about 750 MB, and until it ends the scans say what was not checked.

The image has only the program, the licenses and the certificates of the authorities: about 55 MB, without a shell, as user 65532 on a read-only filesystem. This file builds it from the sources; to use a release put `image: ghcr.io/joeg-ita/chark-server:VERSION` in place of `image` and `build`.

## On Kubernetes { #kubernetes }

The [Helm chart](https://github.com/joeg-ita/chark/tree/master/deploy/helm/chark) installs the server. PostgreSQL must already be there.

```sh
kubectl create secret generic chark \
  --from-literal=database-url='postgres://chark:…@db.example.com/chark' \
  --from-literal=secrets-key="$(openssl rand -hex 32)"      # keep it: without it the git tokens are lost
helm install chark deploy/helm/chark --set ingress.enabled=true,ingress.host=chark.example.com,ingress.tlsSecret=chark-tls
echo "$ADMIN_PASSWORD" | kubectl exec -i deploy/chark -- /chark-server admin create alice
```

`values.yaml` explains every value. The keys of [`chark-server.yml`](configurazione.md) go under `config`.

- **Memory**: the limit of the container must be more than `scan.workers` × `scan.max_memory`, plus 512 MiB. If the container reaches its limit first, Kubernetes restarts all of it, with the other scans.
- **More replicas** share `data_dir`: they need a volume `ReadWriteMany`, and the chart refuses them without it. One replica with more workers is simpler.
- **Large uploads**: the ingress must accept them, for example with `nginx.ingress.kubernetes.io/proxy-body-size: 2g`.
- **Upgrade**: with one replica the server is off for some seconds. The scans in progress go back to the queue.

## As a program

```sh
make build && sudo install bin/chark-server /usr/local/bin/
sudo chark-server config init /etc/chark/chark-server.yml
```

```ini title="/etc/systemd/system/chark-server.service"
[Unit]
Description=chark server
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
User=chark
ExecStart=/usr/local/bin/chark-server serve -c /etc/chark/chark-server.yml
StateDirectory=chark
Restart=on-failure
TimeoutStopSec=60
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

The program has no dependencies. Create the user `chark`, and give the URL of the database in a file that only that user can read:

```yaml title="/etc/chark/chark-server.yml"
database: {url_file: /etc/chark/database-url}
data_dir: /var/lib/chark
```

## TLS

On an address that is not loopback the server refuses to start without TLS, and the client refuses to send credentials over plain `http`.

=== "In the server"

    ```yaml
    listen: 0.0.0.0:8443
    tls: {cert: /etc/chark/tls.crt, key: /etc/chark/tls.key}
    ```

=== "In a reverse proxy"

    ```yaml
    listen: 0.0.0.0:8080
    insecure_http: true               # only the proxy must reach this address
    trusted_proxies: [10.0.0.0/8]     # who can say the address of the client
    ```

    Without `trusted_proxies` all the clients share the same limit of login attempts. Let the proxy accept uploads as large as `uploads.max_size`.

## Web interface { #web }

The [pages for the browser](../guida/web.md) are at `/ui/` on the same address as the API, and `/` leads there. There is nothing else to install.

- **People must reach it over `https`**: from an `http` address that is not `localhost` the browser does not keep the session, and the login fails. Behind a proxy or an ingress the TLS can end there; make it redirect `http` to `https`.
- **Publish it at the root of a host**, such as `https://chark.example.com/`. Under a path, such as `/chark/`, it does not work.
- **The proxy must forward `/ui/` and `/api/`**, with the original `Host`, and leave the cookies and the `Content-Security-Policy` header as they are.
- **For the login with the identity provider** set `web.public_url` to that address. In the Helm chart it goes under `config`.

```yaml title="chark-server.yml"
web:
  public_url: https://chark.example.com
```

If you do not want it, `web.enabled: false` turns it off.

## Private repositories

To keep tokens for git, the server needs an encryption key, outside the database:

```sh
openssl rand -hex 32 | sudo install -m 0400 -o chark /dev/stdin /etc/chark/secrets.key
```

```yaml title="chark-server.yml"
secrets_key_file: /etc/chark/secrets.key
```

If it is lost or changed, the tokens must be entered again.

## Verify

```sh
curl https://chark.example.com/readyz
chark --server https://chark.example.com login -u alice
chark --server https://chark.example.com whoami
```

Then open `https://chark.example.com/` in the browser and log in.

## Next steps

- [Vulnerability database](vulndb.md): load it and keep it up to date.
- [Running the server](esercizio.md): metrics, backup, upgrades.
- [Configuration](configurazione.md): every key.
