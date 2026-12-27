# Identity provider OIDC

Le persone possono entrare con l'identity provider dell'azienda invece che con una password conservata da chark. Le pipeline continuano a usare le API key.

!!! abstract "Cosa serve"
    Un provider OpenID Connect · il server in grado di raggiungerlo · un `system-admin` **con password**, per quando il provider non risponde

chark segue lo standard ed è stato provato con [Dex](https://dexidp.io/). Keycloak, Entra ID, Google e Okta parlano lo stesso protocollo ma non sono ancora stati provati.

## 1. Registrare il client

Nel provider crea un client (applicazione) di tipo *native* o *web* con:

| Impostazione | Valore |
|---|---|
| Flusso | Authorization code, con PKCE |
| Indirizzo di ritorno | `http://127.0.0.1/callback`, con qualsiasi porta |
| Scope | `openid`, `profile`, `email` |

Se il provider vuole un indirizzo esatto, scegli una porta: `http://127.0.0.1:18000/callback`, e imposta `redirect_port: 18000`.

## 2. Configurare il server

```yaml title="chark-server.yml"
auth:
  oidc:
    issuer: https://id.example.com/realms/acme
    client_id: chark
    client_secret_file: /etc/chark/oidc-secret   # o CHARK_OIDC_CLIENT_SECRET; nessuno per un client pubblico
    username_claim: preferred_username
```

| Chiave | Default | Significato |
|---|---|---|
| `issuer` | | Indirizzo del provider, `https`. Senza, solo password. |
| `client_id`, `client_secret_file` | | Quelli del client. Il segreto non è ammesso nel file. |
| `username_claim` | `preferred_username` | Il claim confrontato con gli username al primo accesso. `email` funziona solo se il provider la dichiara verificata. |
| `scopes` | `[profile, email]` | Oltre a `openid`. |
| `create_users` | `false` | Crea un utente, senza ruoli, per chiunque il provider faccia entrare. |
| `redirect_port` | `0` | Porta dell'indirizzo di ritorno; 0 è una qualsiasi. |

!!! danger "`create_users`"
    Attivalo solo con un provider che contiene soltanto le tue persone. Con uno pubblico, chiunque potrebbe diventare un utente.

## 3. Dire chi può entrare

```sh
chark user create ada --oidc      # ada è il nome che dà il provider
chark user set-oidc bob           # bob esiste già: qui perde la password
```

## 4. Verificare

```sh
chark login                       # apre il browser
chark login --no-browser          # su una macchina che non ne ha uno
```

Con `--no-browser`, apri l'indirizzo altrove. Il browser finisce su una pagina che non si apre: incollane l'indirizzo nel terminale.

## Come vengono riconosciute le persone

L'username conta solo al primo accesso, che registra l'issuer e l'ID permanente della persona. Da lì in poi:

- un nome nuovo nel provider non cambia nulla;
- nessun altro può prendere quell'utente, nemmeno con lo stesso nome;
- un utente con password non viene mai assegnato a chi arriva dal provider.

Per una persona con un'identità nuova (l'account è stato ricreato) serve di nuovo `chark user set-oidc`.

## Cosa sapere

- I ruoli si danno in chark: i gruppi del provider non vengono letti.
- Chi viene rimosso dal provider conserva la sessione aperta fino alla scadenza (`auth.session_ttl`, 12 ore). `chark user disable` la chiude subito.
- `chark-server admin reset-password UTENTE`, sulla macchina del server, ridà una password a chiunque.
