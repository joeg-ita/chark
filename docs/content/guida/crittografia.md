# Cryptography

Every scan makes an inventory of the cryptography. It is in the CycloneDX reports with the components, and alone in the `cbom-json` and `cbom-xml` formats.

```sh
chark cbom shop.war > cbom.json
```

## Where it is found

| Plugin | Finds |
|---|---|
| `java-crypto` | What compiled classes ask of the Java API (`Cipher.getInstance`, `Signature`, `KeyPairGenerator`, `SSLContext`, enabled protocols and suites) and the Bouncy Castle classes they create. Names are followed through variables, fields, branches and methods of the same class. |
| `go-crypto` | The cryptographic functions linked in Go binaries, also stripped ones. |
| `key-material` | Certificates, public and private keys and keystores: PEM, DER, OpenSSH, PKCS #12, JKS, JCEKS. |
| `crypto-config` | TLS and SSH settings of OpenSSH, OpenSSL, nginx, Apache, HAProxy, Tomcat, and of properties and YAML files. |
| `crypto-libraries` | The algorithms that the version of a known library offers: Bouncy Castle, Conscrypt, Tink, pyca/cryptography… |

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
- Only the **compiled** code of Java and Go is analyzed: give chark the jar or the program, not the repository. The other languages are covered through their libraries, and only if there is a lock file. A warning counts the source files that were not analyzed. How chark [compares with other tools](../concetti/accuratezza.md#cryptography).
- A name passed between classes, or read from a file, is reported as chosen at run time. Cipher strings such as `HIGH` are not expanded.
- `.p7b` and BKS files are not read.
