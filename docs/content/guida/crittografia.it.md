# Crittografia

Ogni scansione fa un inventario della crittografia. È nei report CycloneDX insieme ai componenti, e da solo nei formati `cbom-json` e `cbom-xml`.

```sh
chark cbom shop.war > cbom.json
```

## Dove viene trovata

| Plugin | Trova |
|---|---|
| `java-crypto` | Ciò che le classi compilate chiedono all'API Java (`Cipher.getInstance`, `Signature`, `KeyPairGenerator`, `SSLContext`, protocolli e suite abilitati) e le classi di Bouncy Castle e Tink che usano. I nomi sono seguiti attraverso variabili, campi, rami e metodi della stessa classe. |
| `go-crypto` | Le funzioni crittografiche collegate nei binari Go, anche stripped. |
| `source-crypto` | Ciò che il [codice sorgente](#source) chiede alle librerie crittografiche: Python, JavaScript, TypeScript, C#, Java, Kotlin, Scala, Go, PHP, Ruby, Rust, C e C++. |
| `key-material` | Certificati, chiavi pubbliche e private e keystore: PEM, DER, OpenSSH, PKCS #12, JKS, JCEKS. |
| `crypto-config` | Le impostazioni TLS e SSH di OpenSSH, OpenSSL, nginx, Apache, HAProxy, Tomcat, e di file properties e YAML. |
| `crypto-libraries` | Gli algoritmi che offre la versione di una libreria nota: Bouncy Castle, Conscrypt, Tink, pyca/cryptography… |

## Codice sorgente { #source }

chark legge gli import di ogni file e riconosce le chiamate alle librerie che conosce, con i loro argomenti: algoritmo, modo, dimensione e curva della chiave. Ogni uso ha un file e una riga.

| Linguaggio | Librerie |
|---|---|
| Python | `hashlib`, `hmac`, `ssl`, pyca/cryptography, PyCryptodome, PyNaCl, bcrypt, argon2, passlib, PyJWT, python-jose, Authlib |
| JavaScript, TypeScript | `crypto` di Node.js, Web Cryptography, noble, crypto-js, node-forge, TweetNaCl, jsonwebtoken, bcrypt, argon2 |
| C# | `System.Security.Cryptography`, Bouncy Castle, Microsoft.IdentityModel, BCrypt.Net |
| Java, Kotlin, Scala | API Java, Bouncy Castle, Tink, Guava, Commons Codec, Nimbus, jjwt, Spring Security |
| Go | Standard library, `golang.org/x/crypto`, golang-jwt |
| PHP, Ruby | OpenSSL, `hash`, `Digest`, sodium, phpseclib, RbNaCl, JWT |
| Rust | RustCrypto, ring, aws-lc-rs, dalek, openssl |
| C, C++ | OpenSSL, Mbed TLS, libsodium, Libgcrypt, CNG, CommonCrypto |

- **Un nome scelto a runtime** è segnalato come `Cipher chosen at run time`. Se lo stesso file contiene nomi adatti, come in una tabella di algoritmi, vengono segnalati anche quelli: il contesto dell'evidenza dice `near … that takes the name at run time`. Sono ciò che il codice può usare, non ciò che usa di certo.
- **I test** sono saltati.
- **Le copie delle dipendenze** (`node_modules`, `vendor`, `site-packages`…) sono saltate, e un avviso le conta. Per leggere anche quelle:

```yaml title="chark-server.yml"
plugins:
  source-crypto: {dependencies: true, tests: false}
```

## Leggere la tabella

```text
ALGORITHM              PRIMITIVE  BITS  PQ LEVEL  FOUND  USED BY
MD5                    hash       0     0         1      log4j-core
RSA-2048               pke        112   0         -      1 certificates

PROTOCOL  CIPHER SUITES  FOUND  USED BY
TLS 1.2   -              1      shop

CERTIFICATE       EXPIRES     KEY       SIGNATURE              LOCATION
shop.example.com  2027-10-23  RSA-2048  RSA-PKCS1-1.5-SHA-256  shop.war!/WEB-INF/classes/server.crt
```

| Colonna | Significato |
|---|---|
| `BITS` | Sicurezza classica, non lunghezza della chiave: RSA-2048 vale 112 bit. |
| `PQ LEVEL` | Categoria di sicurezza NIST contro un computer quantistico, da 1 a 5; 0 è nessuna. |
| `FOUND` | In quanti punti se ne è visto l'uso. |

Gli algoritmi che una libreria [si limita a fornire](../concetti/modello.md) sono contati sotto la tabella.

## Chiavi e keystore

Il valore di una chiave privata non è mai in un report: solo tipo, dimensione e posizione. Una chiave privata in un artefatto merita già di per sé una domanda.

I keystore vengono provati con una password vuota, con `changeit` e con quelle dell'amministratore:

```yaml title="chark-server.yml"
plugins:
  key-material: {keystore_passwords: [s3cret]}
```

## Limiti

- Un programma Go con `crypto/tls` contiene quasi tutti gli algoritmi della standard library, anche quelli vecchi: collegato non significa eseguito.
- Per Java e Go l'artefatto compilato dice più del sorgente: contiene anche le dipendenze. Nel codice sorgente i nomi sono seguiti solo dentro un file, una libreria fuori dalla tabella non è vista, e nemmeno un algoritmo che il progetto implementa da sé, come Diffie-Hellman con `pow()`. Swift, Objective-C, Dart ed Elixir non vengono letti: un avviso ne conta i file. Come chark si [confronta con altri strumenti](../concetti/accuratezza.md#cryptography).
- Un nome passato tra classi, o letto da un file, è segnalato come scelto a runtime. Le cipher string come `HIGH` non vengono espanse.
- I file `.p7b` e BKS non vengono letti.
