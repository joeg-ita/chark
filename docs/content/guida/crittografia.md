---
title: "Generate a CBOM: cryptography inventory of code and jars"
description: "Make a cryptographic bill of materials from Java bytecode, source code, Go binaries, keystores, certificates and TLS configurations, in CycloneDX."
---

# Cryptography

Every scan makes an inventory of the cryptography. It is in the CycloneDX reports with the components, and alone in the `cbom-json` and `cbom-xml` formats.

```sh
chark cbom shop.war > cbom.json
```

## Where it is found

| Plugin | Finds |
|---|---|
| `java-crypto` | What compiled classes ask of the Java API (`Cipher.getInstance`, `Signature`, `KeyPairGenerator`, `SSLContext`, enabled protocols and suites) and what they take from the [known libraries](#libraries-java-go). Names are followed through variables, fields, branches and methods of the same class. |
| `go-crypto` | The cryptographic functions linked in Go binaries, also stripped ones. |
| `source-crypto` | What [source code](#source) asks of the cryptographic libraries: Python, JavaScript, TypeScript, C#, Java, Kotlin, Scala, Go, PHP, Ruby, Rust, C, C++, Swift, Objective-C, Dart and Elixir. |
| `key-material` | Certificates, public and private keys and keystores: PEM, DER, OpenSSH, PKCS #12, JKS, JCEKS. |
| `crypto-config` | TLS and SSH settings of OpenSSH, OpenSSL, nginx, Apache, HAProxy, Tomcat, and of properties and YAML files. |
| `crypto-libraries` | The algorithms that the version of a [known library](#packages) offers. |

## Known libraries { #packages }

chark knows which algorithms about 700 packages offer, and from which version: the libraries that it recognizes in the source code, and OpenSSL, GnuTLS, NSS, Libgcrypt, Nettle, libsodium, Mbed TLS and wolfSSL in the packages of Debian, Ubuntu, Fedora, Red Hat, SUSE and Alpine. The relationship is `provides`: the algorithm is available, which does not mean that it is used.

- **A package that is not known**, but whose name suggests cryptography, is named in a warning of `crypto-libraries`. chark does not know what it offers.
- **What depends on how a distribution builds a library** is left out, such as the post-quantum algorithms of GnuTLS and wolfSSL.
- **The modules of Go** have no `provides`: what a program uses is read in the binary or in the source.

## Source code { #source }

chark reads the imports of each file, and recognizes the calls to the libraries it knows with their arguments: algorithm, mode, size and curve of the key. Every use has a file and a line.

| Language | Libraries |
|---|---|
| Python, JavaScript, TypeScript | The main libraries, [listed below](#libraries) |
| C# | `System.Security.Cryptography`, Bouncy Castle, Microsoft.IdentityModel, ASP.NET Core Identity and Data Protection, NSec, Sodium.Core, Geralt, NaCl.Core, jose-jwt, JWT.NET, BCrypt.Net, Argon2, Scrypt.NET, Blake2Fast, Blake3, Otp.NET, SSH.NET, Chaos.NaCl, IdentityServer, Pkcs11Interop, MimeKit, Certes, WebPush, Fido2, Azure Key Vault, AWS KMS, Google Cloud KMS |
| Java, Kotlin, Scala, Go | The main libraries, [listed below](#libraries-java-go) |
| PHP | OpenSSL, `hash`, sodium, `password_hash`, phpseclib, Firebase JWT, lcobucci/jwt, web-token, Defuse, Halite, PASETO, Laravel, Symfony, Laminas, CodeIgniter, CakePHP, Yii, OTPHP, Google2FA |
| Ruby | OpenSSL, `Digest`, RbNaCl, bcrypt, Argon2, scrypt, JWT, json-jwt, JWE, PASETO, Rails and Active Record Encryption, Lockbox, Blind Index, attr_encrypted, symmetric-encryption, Fernet, Devise, Authlogic, ROTP, WebAuthn, net-ssh, SSHKey, ssh_data, GPGME, ruby-saml, Xmlenc, Web Push |
| Rust | RustCrypto, dalek, coset, webauthn-rs, aws-sdk-kms, ring, aws-lc-rs, openssl, boring, rustls, native-tls, rcgen, libcrux, orion, sodiumoxide, dryoc, cryptoxide, `crypto_box`, secp256k1, blst, snow, russh, ssh-key, sequoia-openpgp, rPGP, age, jsonwebtoken, jwt-simple, josekit, biscuit, openidconnect, pasetors, totp-rs, hpke, cryptoki, FIPS 203–205, pqcrypto, oqs |
| C, C++ | OpenSSL, BoringSSL, AWS-LC, wolfSSL and wolfCrypt, Mbed TLS and PSA, GnuTLS, Nettle, Libgcrypt, libsodium, NSS, PKCS #11, Botan, Crypto++, liboqs, s2n-tls, Qt, GLib, CNG and CryptoAPI, CommonCrypto, libsecp256k1, libargon2, libssh, libssh2 |
| Swift | CryptoKit and swift-crypto, CommonCrypto, Security (`SecKey`, Keychain) and Network, CryptoSwift, swift-sodium, RNCryptor, SwiftyRSA, SwCrypt, IDZSwiftCommonCrypto, BlueCryptor, BlueRSA, BlueECC, JWTKit, Swift-JWT, JOSESwift, JSONWebToken, Vapor, Hummingbird, swift-secp256k1, web3swift, Citadel, SwiftNIO SSH, Argon2Swift, SwiftOTP, OneTimePassword, SwiftKyber, SwiftDilithium |
| Objective-C | CommonCrypto, Security, Network, RNCryptor, JWT, ObjectivePGP, and the libraries of C |
| Dart | crypto, cryptography, webcrypto, Pointy Castle, encrypt, hashlib, steel_crypt, sodium, flutter_sodium, pinenacl, tweetnacl, bcrypt, dbcrypt, argon2, dargon2, dart_jsonwebtoken, jose, corsac_jwt, jaguar_jwt, otp, fast_rsa, rsa_encrypt, ninja, elliptic, ecdsa, web3dart, blockchain_utils, dartssh2, libsignal_protocol_dart, dart_pg, oqs, `dart:io` |
| Elixir | `:crypto`, `:public_key` and `:ssl` of Erlang, Plug.Crypto, Phoenix.Token, bcrypt_elixir, argon2_elixir, pbkdf2_elixir, Comeonin, erlang-jose, Joken, Cloak, ExCrypto, X509, enacl, libsalty2, kcl, Paseto, Fernet, NimbleTOTP, pot, Blake2, Blake3, ex_keccak, ExSecp256k1, Curvy, pqclean, HPKE |

- **A name chosen at run time** is reported as `Cipher chosen at run time`. If the same file has names that fit, as in a table of algorithms, they are reported too: the context of the evidence says `near … that takes the name at run time`. They are what the code can use, not what it certainly uses.
- **A name that goes through another file** is followed where the imports say which one, in JavaScript, TypeScript, Python, Java, Kotlin and PHP. It can be a constant, `createHash(HashType.SHA256)`, or the argument of a function of the project that gives it to a library, `digest("sha256", data)`: the evidence is then the call, and its context says `given to crypto.createHash in src/util.ts:12`. The function itself is still reported as chosen at run time, because chark may not see every call.
- **The value of a variable** is looked for in the function of the call, in those around it and outside of any function. A parameter without a default is chosen at run time.
- **In C and C++** a long table of constants, as that of the cipher suites, is what the program knows, not what it uses: the context of the evidence ends with `in a table`.
- **In Swift** the functions of C are recognized too, such as `CC_SHA256` and `SecKeyCreateSignature`. A name such as `.sha256` means something only as an argument of a call that chark knows.
- **Tests** are skipped.
- **Copies of the dependencies** (`node_modules`, `vendor`, `site-packages`…) are skipped, and a warning counts them. To read them too:

```yaml title="chark-server.yml"
plugins:
  source-crypto: {dependencies: true, tests: false}
```

### Which library is called { #called }

In source code and in Java classes chark links each call to the component that it calls, so that the [post-quantum plan](post-quantum.md) can say what to upgrade. The component must be in the scan, and visible from that file: in a lock file or a manifest of its directory or of one above, or in the same archive.

```sh
chark report SCAN_ID -f chark-json | jq '.components as $c | .cryptoAssets[] | .name as $n | .evidence[]? | select(.library)
  | {algorithm: $n, location, line, api, library: (.library as $l | $c[] | select(.id == $l) | .name + " " + .version)}'
```

A wrong library is worse than none, so nothing is said when:

- more than one package fits, or the nearest place has more versions of it;
- the code does not name the package, as often in C# and Ruby, where a class is known by its name alone;
- the language is C, C++ or Objective-C, or the package comes from CocoaPods;
- it is a Go binary: there the modules already have `provides`.

### Libraries of Python and JavaScript { #libraries }

| | Python | JavaScript, TypeScript |
|---|---|---|
| General | pyca/cryptography, PyCryptodome (`Crypto`, `Cryptodome`), M2Crypto, pyOpenSSL, oscrypto, Tink | crypto-js, crypto-es, node-forge, sjcl, asmcrypto.js, jsrsasign, noble, `@stablelib`, `@oslojs/crypto`, tink-crypto, expo-crypto |
| Of the platform | `hashlib`, `hmac`, `ssl`, `crypt` | `crypto`, `tls` and `https` of Node.js, react-native-quick-crypto, crypto-browserify and its parts, Web Cryptography, Bun |
| libsodium | PyNaCl, pysodium, libnacl | libsodium-wrappers, sodium-native, sodium-universal, sodium-plus, TweetNaCl |
| Passwords and derivation | bcrypt, argon2-cffi, scrypt, passlib, pwdlib, Flask-Bcrypt, Werkzeug, Django, hkdf, pyotp | bcrypt, bcryptjs, argon2, hash-wasm, scrypt-js, secure-password, futoin-hkdf, `@panva/hkdf`, bip39, speakeasy, otpauth, otplib |
| Tokens and sessions | PyJWT, python-jose, joserfc, Authlib, jwcrypto, pyjwkest, itsdangerous | jsonwebtoken, jose, node-jose, jws, fast-jwt, jwt-simple, njwt, express-jwt, koa-jwt, passport-jwt, `@nestjs/jwt`, `@fastify/jwt`, paseto, `@hapi/iron`, iron-session, cookie-signature, keygrip |
| Hash | pysha3, blake3, siphash24, gmssl | hash.js, sha.js, jsSHA, js-sha3, js-sha256, js-sha512, keccak, blakejs, blake2, blake3, spark-md5, ts-md5, object-hash, hasha |
| Ciphers and RSA | pyaes, pyDes, tgcrypto, rsa | aes-js, des.js, cryptr, simple-crypto-js, node-rsa, jsencrypt, sm-crypto, gm-crypto |
| Elliptic curves | ecdsa, fastecdsa, starkbank-ecdsa, coincurve, eth-keys, eth-account, web3, py_ecc | elliptic, secp256k1, eccrypto, eciesjs, ed2curve, curve25519-js, ethers, viem, web3-utils, ethereum-cryptography |
| Messages, keys and devices | PGPy, paramiko, asyncssh, signxml, xmlsec, pysaml2, python3-saml, pyHanko, endesive, josepy, aioquic, python-pkcs11, PyKCS11, AWS Encryption SDK | OpenPGP.js, xml-crypto, xmldsigjs, node-saml, passport-saml, PKI.js, acme-client, pkcs11js |
| WebAuthn, COSE and cloud | webauthn, fido2, cwt, pycose, Azure Key Vault, Google Cloud KMS, hvac | `@simplewebauthn/server`, AWS KMS, Azure Key Vault |
| Post-quantum and HPKE | liboqs-python, kyber-py, dilithium-py, pqcrypto, PySPX, pyhpke | `@noble/post-quantum`, mlkem, crystals-kyber, `@oqs/liboqs-js`, liboqs-node, sphincs, `@hpke` |

- **Libraries that a page loads** without an import are recognized by their global name, such as `CryptoJS`, `forge` or `sjcl`.
- **The identifiers of XML signatures**, such as `http://www.w3.org/2000/09/xmldsig#rsa-sha1`, are recognized in any text and in every language. So are the names of the Noise protocols and the algorithms of AWS KMS, Google Cloud KMS and the transit engine of Vault: `RSASSA_PSS_SHA_256`, `EC_SIGN_P256_SHA256`, `aes256-gcm96`.
- **The numbers of WebAuthn**, such as `alg: -7`, are recognized in the files that speak of it.
- **What a library uses when the code does not say** is reported if it is the same in all the common versions: `jwt.encode(claims, key)` is `HMAC-SHA-256`.
- A library that uses cryptography inside, such as requests or axios, adds nothing: the call does not say with what.

### Libraries of Java and Go { #libraries-java-go }

For Java the table is also that of the compiled classes, and for Go that of the programs.

| | Java, Kotlin, Scala | Go |
|---|---|---|
| General | Java API, Bouncy Castle, Tink, Commons Codec, Commons Crypto, Guava, Okio, Hutool, Cryptacular, cryptography-kotlin, web3j | Standard library, `golang.org/x/crypto`, Tink, CIRCL, `filippo.io`, cryptopasta, openssl |
| libsodium | lazysodium, Kalium, xsalsa20poly1305 | libsodium-go, sodium, `kevinburke/nacl` |
| Passwords and derivation | jBCrypt, bcrypt and HKDF of `at.favre.lib`, argon2-jvm, Password4j, scrypt, Jasypt, Spring Security, Shiro, java-otp, totp, GoogleAuth, kotlin-onetimepassword | argon2id, `matthewhartstonge/argon2`, simple-scrypt, `GehirnInc/crypt`, `pquerna/otp`, scram |
| Tokens and sessions | java-jwt, Nimbus JOSE+JWT, jjwt, jose4j, FusionAuth, SmallRye, Vert.x, Keycloak, jwt-scala, jpaseto, Fernet | golang-jwt, go-jose, jwx, `cristalhq/jwt`, `gbrlsnchs/jwt`, `kataras/jwt`, `pascaldekloe/jwt`, paseto, securecookie, fernet-go |
| Hash and ciphers | BLAKE3, siv-mode | sha256-simd, md5-simd, blake3, blake2b, SipHash, ChaCha20, CMAC, AES-SIV, Miscreant, sio |
| Elliptic curves | eddsa, curve25519-java, bitcoinj | edwards25519, ed25519consensus, curve25519-voi, btcec, `decred/dcrd`, go-ethereum, gnark-crypto, blst |
| Messages and certificates | PGPainless, Santuario, OpenSAML, WSS4J, DSS, iText, OpenPDF, acme4j, Zip4j, libsignal | ProtonMail go-crypto and gopenpgp, age, minisign, goxmldsig, saml, go-cose, pkcs7, go-pkcs12, lego, CertMagic |
| Networks | JSch, sshj, Apache MINA SSHD, OkHttp, Netty, Vert.x | `crypto/tls`, `x/crypto/ssh`, go-libp2p, quic-go, `flynn/noise` |
| Devices and cloud | Android Keystore and Jetpack Security, SQLCipher, Yubico WebAuthn, webauthn4j, AWS KMS and Encryption SDK, Azure Key Vault, Google Cloud KMS | pkcs11, crypto11, go-tpm, go-webauthn, AWS KMS, Azure Key Vault, Google Cloud KMS |
| Post-quantum and national algorithms | liboqs-java, Bouncy Castle | CIRCL, `filippo.io/mldsa`, `filippo.io/hpke`, liboqs-go, gmsm |

- **Modules that changed name**, such as `dgrijalva/jwt-go` or `square/go-jose`, are recognized as the current one, and in Java so are the copies under another package.
- **The methods of a variable** are recognized if the file says its type.
- **The names of the Java API**, such as `"AES/GCM/NoPadding"` or `"HmacSHA256"`, are recognized also where no call is near: they go to another class of the project. Those that are only compared are not.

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

## Limits { #limits }

- A Go program with `crypto/tls` contains most of the algorithms of the standard library, old ones included: linked does not mean executed.
- For Java and Go the compiled artifact says more than the source: it has the dependencies too. In the source code a library outside the table is not seen, and neither is an algorithm that the project implements by itself, such as Diffie-Hellman with `pow()`. In C, C++, C#, Java, Kotlin, Swift and Dart it is seen if the function or the class has its name: `blowfish_encrypt`, `class RC4`, `CSHA1::Write`. In Swift and Dart only the types are seen. Other languages, such as Erlang and Perl, are not read: a warning counts their files. How chark [compares with other tools](../concetti/accuratezza.md#cryptography).
- From a file to another, chark follows only a constant with a single value that is a text, and a function that gives its parameter directly to a library. It does not follow what a function returns, the method of an object whose class is not written in the call, two functions in a row, the default export of a module, the packages of a monorepo and the short paths of `tsconfig.json`. In the other languages names are followed only inside a file. What is not followed, or is read from a file or from the configuration, is reported as chosen at run time where the library is called. Cipher strings such as `HIGH` are not expanded.
- `.p7b` and BKS files are not read.
