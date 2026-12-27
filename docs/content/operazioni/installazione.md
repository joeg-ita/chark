# Installation

The server needs PostgreSQL 16 or later and a directory. It can run in containers or as a program on a machine.

## With Docker Compose

```sh
git clone https://github.com/joeg-ita/chark.git && cd chark
export CHARK_DB_PASSWORD=$(openssl rand -hex 24)          # keep it: letters and digits only
docker compose -f deploy/compose.yml up -d --build
echo "$ADMIN_PASSWORD" | docker compose -f deploy/compose.yml exec -T server /chark-server admin create alice
```

It starts PostgreSQL and the server, on `127.0.0.1:8080` (`CHARK_PORT` changes the port). The settings are in `deploy/chark-server.yml`, where the vulnerability data are updated every day: the first download is about 600 MB, and until it ends the scans say what was not checked.

The image has only the program and the certificates of the authorities: about 55 MB, without a shell, as user 65532 on a read-only filesystem. It is built from the sources, because none is published yet.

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

## Next steps

- [Vulnerability database](vulndb.md): load it and keep it up to date.
- [Running the server](esercizio.md): metrics, backup, upgrades.
- [Configuration](configurazione.md): every key.
