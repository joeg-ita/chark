# Cryptography

Every scan makes an inventory of the cryptography. It is in the CycloneDX reports with the components, and alone in the `cbom-json` and `cbom-xml` formats.

```sh
chark cbom shop.war > cbom.json
```

## Where it is found

| Plugin | Finds |
|---|---|
| `java-crypto` | What compiled classes ask of the Java API (`Cipher.getInstance`, `Signature`, `KeyPairGenerator`, `SSLContext`, enabled protocols and suites) and the classes of Bouncy Castle and Tink they use. Names are followed through variables, fields, branches and methods of the same class. |
| `go-crypto` | The cryptographic functions linked in Go binaries, also stripped ones. |
| `source-crypto` | What [source code](#source) asks of the cryptographic libraries: Python, JavaScript, TypeScript, C#, Java, Kotlin, Scala, Go, PHP, Ruby, Rust, C and C++. |
| `key-material` | Certificates, public and private keys and keystores: PEM, DER, OpenSSH, PKCS #12, JKS, JCEKS. |
| `crypto-config` | TLS and SSH settings of OpenSSH, OpenSSL, nginx, Apache, HAProxy, Tomcat, and of properties and YAML files. |
| `crypto-libraries` | The algorithms that the version of a known library offers: Bouncy Castle, Conscrypt, Tink, pyca/cryptography… |

## Source code { #source }

chark reads the imports of each file, and recognizes the calls to the libraries it knows with their arguments: algorithm, mode, size and curve of the key. Every use has a file and a line.

| Language | Libraries |
|---|---|
| Python | `hashlib`, `hmac`, `ssl`, pyca/cryptography, PyCryptodome, PyNaCl, bcrypt, argon2, passlib, PyJWT, python-jose, Authlib |
| JavaScript, TypeScript | `crypto` of Node.js, Web Cryptography, noble, crypto-js, node-forge, TweetNaCl, jsonwebtoken, bcrypt, argon2 |
| C# | `System.Security.Cryptography`, Bouncy Castle, Microsoft.IdentityModel, BCrypt.Net |
| Java, Kotlin, Scala | Java API, Bouncy Castle, Tink, Guava, Commons Codec, Nimbus, jjwt, Spring Security |
| Go | Standard library, `golang.org/x/crypto`, golang-jwt |
| PHP, Ruby | OpenSSL, `hash`, `Digest`, sodium, phpseclib, RbNaCl, JWT |
| Rust | RustCrypto, ring, aws-lc-rs, dalek, openssl |
| C, C++ | OpenSSL, Mbed TLS, libsodium, Libgcrypt, CNG, CommonCrypto |

- **A name chosen at run time** is reported as `Cipher chosen at run time`. If the same file has names that fit, as in a table of algorithms, they are reported too: the context of the evidence says `near … that takes the name at run time`. They are what the code can use, not what it certainly uses.
- **Tests** are skipped.
- **Copies of the dependencies** (`node_modules`, `vendor`, `site-packages`…) are skipped, and a warning counts them. To read them too:

```yaml title="chark-server.yml"
plugins:
  source-crypto: {dependencies: true, tests: false}
```

## Reading the table

```text
ALGORITHM              PRIMITIVE  BITS  PQ LEVEL  FOUND  USED BY
MD5                    hash       0     0         1      log4j-core
RSA-2048               pke        112   0         -      1 certificates

PROTOCOL  CIPHER SUITES  FOUND  USED BY
TLS 1.2   -              1      shop

CERTIFICATE       EXPIRES     KEY       SIGNATURE              LOCATION
shop.example.com  2027-10-23  RSA-2048  RSA-PKCS1-1.5-SHA-256  shop.war!/WEB-INF/classes/server.crt
```

| Column | Meaning |
|---|---|
| `BITS` | Classical security, not the length of the key: RSA-2048 is worth 112 bits. |
| `PQ LEVEL` | NIST security category against a quantum computer, from 1 to 5; 0 is none. |
| `FOUND` | In how many places its use was seen. |

The algorithms that a library [only provides](../concetti/modello.md) are counted under the table.

## Keys and keystores

The value of a private key is never in a report: only its type, size and place. A private key in an artifact is worth a question by itself.

Keystores are tried with an empty password, with `changeit` and with those of the administrator:

```yaml title="chark-server.yml"
plugins:
  key-material: {keystore_passwords: [s3cret]}
```

## Limits

- A Go program with `crypto/tls` contains most of the algorithms of the standard library, old ones included: linked does not mean executed.
- For Java and Go the compiled artifact says more than the source: it has the dependencies too. In the source code names are followed only inside a file, a library outside the table is not seen, and neither is an algorithm that the project implements by itself, such as Diffie-Hellman with `pow()`. Swift, Objective-C, Dart and Elixir are not read: a warning counts their files. How chark [compares with other tools](../concetti/accuratezza.md#cryptography).
- A name passed between classes, or read from a file, is reported as chosen at run time. Cipher strings such as `HIGH` are not expanded.
- `.p7b` and BKS files are not read.
