---
title: "Installare chark con Docker Compose, Kubernetes o systemd"
description: "Installa il server chark con Docker Compose, con il chart Helm su Kubernetes o come programma, e verifica la firma di ogni release."
---

# Installazione

Al server servono PostgreSQL 16 o successivo e una directory. Può girare in container o come programma su una macchina.

## Release { #releases }

Le [release](https://github.com/joeg-ita/chark/releases) contengono client e server per Linux e macOS, su amd64 e arm64, e il client per Windows. L'immagine è `ghcr.io/joeg-ita/chark-server`.

Ogni release esce dal workflow del repository, che firma con la propria identità ciò che costruisce: nessuna chiave da custodire o da perdere. Con il [client di GitHub](https://cli.github.com/) controllala prima di installarla:

```sh
version=0.3.0
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify chark_${version}_linux_amd64.tar.gz --repo joeg-ita/chark \
  --signer-workflow joeg-ita/chark/.github/workflows/release.yml
gh attestation verify oci://ghcr.io/joeg-ita/chark-server:$version --repo joeg-ita/chark
```

| File | Che cos'è |
|---|---|
| `SHA256SUMS` | Digest degli archivi e degli SBOM. |
| `chark_….cdx.json`, `chark_….spdx.json` | Lo SBOM degli archivi, scritto da chark stesso. |
| `provenance.sigstore.json` | La firma, per controllare gli archivi senza interrogare GitHub. |

Gli archivi sono riproducibili: `scripts/release.sh v0.3.0` sullo stesso commit, con la versione di Go in `go.mod`, dà gli stessi byte. Le licenze delle librerie sono in `THIRD_PARTY_LICENSES`.

## Con Docker Compose

```sh
git clone https://github.com/joeg-ita/chark.git && cd chark
export CHARK_DB_PASSWORD=$(openssl rand -hex 24)          # conservala: solo lettere e cifre
docker compose -f deploy/compose.yml up -d --build
echo "$ADMIN_PASSWORD" | docker compose -f deploy/compose.yml exec -T server /chark-server admin create alice
```

Avvia PostgreSQL e il server, su `127.0.0.1:8080` (`CHARK_PORT` cambia la porta). Le impostazioni sono in `deploy/chark-server.yml`, dove i dati sulle vulnerabilità si aggiornano ogni giorno: il primo download è di circa 750 MB, e finché non termina le scansioni dicono cosa non è stato verificato.

L'immagine contiene solo il programma, le licenze e i certificati delle autorità: circa 55 MB, senza shell, come utente 65532 su un filesystem in sola lettura. Questo file la costruisce dai sorgenti; per usare una release metti `image: ghcr.io/joeg-ita/chark-server:VERSIONE` al posto di `image` e `build`.

## Su Kubernetes { #kubernetes }

Il [chart Helm](https://github.com/joeg-ita/chark/tree/master/deploy/helm/chark) installa il server. PostgreSQL deve esserci già.

```sh
kubectl create secret generic chark \
  --from-literal=database-url='postgres://chark:…@db.example.com/chark' \
  --from-literal=secrets-key="$(openssl rand -hex 32)"      # conservala: senza, i token git sono persi
helm install chark deploy/helm/chark --set ingress.enabled=true,ingress.host=chark.example.com,ingress.tlsSecret=chark-tls
echo "$ADMIN_PASSWORD" | kubectl exec -i deploy/chark -- /chark-server admin create alice
```

`values.yaml` spiega ogni valore. Le chiavi di [`chark-server.yml`](configurazione.md) vanno sotto `config`.

- **Memoria**: il limite del container deve superare `scan.workers` × `scan.max_memory`, più 512 MiB. Se il container raggiunge prima il suo limite, Kubernetes lo riavvia per intero, con le altre scansioni.
- **Più repliche** condividono `data_dir`: serve un volume `ReadWriteMany`, e senza il chart le rifiuta. Una replica con più worker è più semplice.
- **Upload grandi**: l'ingress deve accettarli, per esempio con `nginx.ingress.kubernetes.io/proxy-body-size: 2g`.
- **Aggiornamento**: con una replica il server è spento per qualche secondo. Le scansioni in corso tornano in coda.

## Come programma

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

Il programma non ha dipendenze. Crea l'utente `chark`, e indica l'URL del database in un file che solo lui può leggere:

```yaml title="/etc/chark/chark-server.yml"
database: {url_file: /etc/chark/database-url}
data_dir: /var/lib/chark
```

## TLS

Su un indirizzo che non è loopback il server rifiuta di partire senza TLS, e il client rifiuta di inviare credenziali in `http`.

=== "Nel server"

    ```yaml
    listen: 0.0.0.0:8443
    tls: {cert: /etc/chark/tls.crt, key: /etc/chark/tls.key}
    ```

=== "In un reverse proxy"

    ```yaml
    listen: 0.0.0.0:8080
    insecure_http: true               # solo il proxy deve raggiungere questo indirizzo
    trusted_proxies: [10.0.0.0/8]     # chi può dire l'indirizzo del client
    ```

    Senza `trusted_proxies` tutti i client condividono lo stesso limite di tentativi di login. Il proxy deve accettare upload grandi quanto `uploads.max_size`.

## Interfaccia web { #web }

Le [pagine per il browser](../guida/web.md) sono in `/ui/`, allo stesso indirizzo dell'API, e `/` porta lì. Non c'è altro da installare.

- **Si deve raggiungere in `https`**: da un indirizzo `http` che non è `localhost` il browser non conserva la sessione, e l'accesso fallisce. Dietro un proxy o un ingress il TLS può finire lì; fagli reindirizzare `http` a `https`.
- **Pubblicala alla radice di un host**, come `https://chark.example.com/`. Sotto un percorso, come `/chark/`, non funziona.
- **Il proxy deve inoltrare `/ui/` e `/api/`**, con l'`Host` originale, e lasciare intatti i cookie e l'header `Content-Security-Policy`.
- **Per l'accesso con l'identity provider** imposta `web.public_url` su quell'indirizzo. Nel chart Helm va sotto `config`.

```yaml title="chark-server.yml"
web:
  public_url: https://chark.example.com
```

Se non la vuoi, `web.enabled: false` la spegne.

## Repository privati

Per conservare i token di git, il server ha bisogno di una chiave di cifratura, fuori dal database:

```sh
openssl rand -hex 32 | sudo install -m 0400 -o chark /dev/stdin /etc/chark/secrets.key
```

```yaml title="chark-server.yml"
secrets_key_file: /etc/chark/secrets.key
```

Se viene persa o cambiata, i token vanno reinseriti.

## Verificare

```sh
curl https://chark.example.com/readyz
chark --server https://chark.example.com login -u alice
chark --server https://chark.example.com whoami
```

Poi apri `https://chark.example.com/` nel browser e accedi.

## Passi successivi

- [Database delle vulnerabilità](vulndb.md): caricarlo e tenerlo aggiornato.
- [Esercizio del server](esercizio.md): metriche, backup, aggiornamenti.
- [Configurazione](configurazione.md): tutte le chiavi.
