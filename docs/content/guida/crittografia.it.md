---
title: "Generare un CBOM: inventario crittografico di codice e jar"
description: "Crea un cryptographic bill of materials da bytecode Java, sorgenti, binari Go, keystore, certificati e configurazioni TLS, in formato CycloneDX."
---

# Crittografia

Ogni scansione fa un inventario della crittografia. È nei report CycloneDX insieme ai componenti, e da solo nei formati `cbom-json` e `cbom-xml`.

```sh
chark cbom shop.war > cbom.json
```

## Dove viene trovata

| Plugin | Trova |
|---|---|
| `java-crypto` | Ciò che le classi compilate chiedono all'API Java (`Cipher.getInstance`, `Signature`, `KeyPairGenerator`, `SSLContext`, protocolli e suite abilitati) e ciò che prendono dalle [librerie note](#libraries-java-go). I nomi sono seguiti attraverso variabili, campi, rami e metodi della stessa classe. |
| `go-crypto` | Le funzioni crittografiche collegate nei binari Go, anche stripped. |
| `source-crypto` | Ciò che il [codice sorgente](#source) chiede alle librerie crittografiche: Python, JavaScript, TypeScript, C#, Java, Kotlin, Scala, Go, PHP, Ruby, Rust, C, C++, Swift, Objective-C, Dart ed Elixir. |
| `key-material` | Certificati, chiavi pubbliche e private e keystore: PEM, DER, OpenSSH, PKCS #12, JKS, JCEKS. |
| `crypto-config` | Le impostazioni TLS e SSH di OpenSSH, OpenSSL, nginx, Apache, HAProxy, Tomcat, e di file properties e YAML. |
| `crypto-libraries` | Gli algoritmi che offre la versione di una [libreria nota](#packages). |

## Librerie note { #packages }

chark sa quali algoritmi offrono circa 700 pacchetti, e da quale versione: le librerie che riconosce nel codice sorgente, e OpenSSL, GnuTLS, NSS, Libgcrypt, Nettle, libsodium, Mbed TLS e wolfSSL nei pacchetti di Debian, Ubuntu, Fedora, Red Hat, SUSE e Alpine. La relazione è `provides`: l'algoritmo è disponibile, il che non significa che sia usato.

- **Un pacchetto non noto**, ma il cui nome fa pensare alla crittografia, è nominato in un avviso di `crypto-libraries`. chark non sa che cosa offre.
- **Ciò che dipende da come una distribuzione compila una libreria** è escluso, come gli algoritmi post-quantistici di GnuTLS e wolfSSL.
- **I moduli di Go** non hanno `provides`: ciò che un programma usa si legge nel binario o nel sorgente.

## Codice sorgente { #source }

chark legge gli import di ogni file e riconosce le chiamate alle librerie che conosce, con i loro argomenti: algoritmo, modo, dimensione e curva della chiave. Ogni uso ha un file e una riga.

| Linguaggio | Librerie |
|---|---|
| Python, JavaScript, TypeScript | Le principali librerie, [elencate sotto](#libraries) |
| C# | `System.Security.Cryptography`, Bouncy Castle, Microsoft.IdentityModel, ASP.NET Core Identity e Data Protection, NSec, Sodium.Core, Geralt, NaCl.Core, jose-jwt, JWT.NET, BCrypt.Net, Argon2, Scrypt.NET, Blake2Fast, Blake3, Otp.NET, SSH.NET, Chaos.NaCl, IdentityServer, Pkcs11Interop, MimeKit, Certes, WebPush, Fido2, Azure Key Vault, AWS KMS, Google Cloud KMS |
| Java, Kotlin, Scala, Go | Le principali librerie, [elencate sotto](#libraries-java-go) |
| PHP | OpenSSL, `hash`, sodium, `password_hash`, phpseclib, Firebase JWT, lcobucci/jwt, web-token, Defuse, Halite, PASETO, Laravel, Symfony, Laminas, CodeIgniter, CakePHP, Yii, OTPHP, Google2FA |
| Ruby | OpenSSL, `Digest`, RbNaCl, bcrypt, Argon2, scrypt, JWT, json-jwt, JWE, PASETO, Rails e Active Record Encryption, Lockbox, Blind Index, attr_encrypted, symmetric-encryption, Fernet, Devise, Authlogic, ROTP, WebAuthn, net-ssh, SSHKey, ssh_data, GPGME, ruby-saml, Xmlenc, Web Push |
| Rust | RustCrypto, dalek, coset, webauthn-rs, aws-sdk-kms, ring, aws-lc-rs, openssl, boring, rustls, native-tls, rcgen, libcrux, orion, sodiumoxide, dryoc, cryptoxide, `crypto_box`, secp256k1, blst, snow, russh, ssh-key, sequoia-openpgp, rPGP, age, jsonwebtoken, jwt-simple, josekit, biscuit, openidconnect, pasetors, totp-rs, hpke, cryptoki, FIPS 203–205, pqcrypto, oqs |
| C, C++ | OpenSSL, BoringSSL, AWS-LC, wolfSSL e wolfCrypt, Mbed TLS e PSA, GnuTLS, Nettle, Libgcrypt, libsodium, NSS, PKCS #11, Botan, Crypto++, liboqs, s2n-tls, Qt, GLib, CNG e CryptoAPI, CommonCrypto, libsecp256k1, libargon2, libssh, libssh2 |
| Swift | CryptoKit e swift-crypto, CommonCrypto, Security (`SecKey`, Keychain) e Network, CryptoSwift, swift-sodium, RNCryptor, SwiftyRSA, SwCrypt, IDZSwiftCommonCrypto, BlueCryptor, BlueRSA, BlueECC, JWTKit, Swift-JWT, JOSESwift, JSONWebToken, Vapor, Hummingbird, swift-secp256k1, web3swift, Citadel, SwiftNIO SSH, Argon2Swift, SwiftOTP, OneTimePassword, SwiftKyber, SwiftDilithium |
| Objective-C | CommonCrypto, Security, Network, RNCryptor, JWT, ObjectivePGP, e le librerie di C |
| Dart | crypto, cryptography, webcrypto, Pointy Castle, encrypt, hashlib, steel_crypt, sodium, flutter_sodium, pinenacl, tweetnacl, bcrypt, dbcrypt, argon2, dargon2, dart_jsonwebtoken, jose, corsac_jwt, jaguar_jwt, otp, fast_rsa, rsa_encrypt, ninja, elliptic, ecdsa, web3dart, blockchain_utils, dartssh2, libsignal_protocol_dart, dart_pg, oqs, `dart:io` |
| Elixir | `:crypto`, `:public_key` e `:ssl` di Erlang, Plug.Crypto, Phoenix.Token, bcrypt_elixir, argon2_elixir, pbkdf2_elixir, Comeonin, erlang-jose, Joken, Cloak, ExCrypto, X509, enacl, libsalty2, kcl, Paseto, Fernet, NimbleTOTP, pot, Blake2, Blake3, ex_keccak, ExSecp256k1, Curvy, pqclean, HPKE |

- **Un nome scelto a runtime** è segnalato come `Cipher chosen at run time`. Se lo stesso file contiene nomi adatti, come in una tabella di algoritmi, vengono segnalati anche quelli: il contesto dell'evidenza dice `near … that takes the name at run time`. Sono ciò che il codice può usare, non ciò che usa di certo.
- **Un nome che passa per un altro file** è seguito dove gli import dicono quale, in JavaScript, TypeScript, Python, Java, Kotlin e PHP. Può essere una costante, `createHash(HashType.SHA256)`, o l'argomento di una funzione del progetto che lo passa a una libreria, `digest("sha256", data)`: in questo caso l'evidenza è la chiamata, e il contesto dice `given to crypto.createHash in src/util.ts:12`. La funzione resta segnalata come scelta a runtime, perché chark può non vedere tutte le chiamate.
- **Il valore di una variabile** è cercato nella funzione della chiamata, in quelle che la contengono e fuori da ogni funzione. Un parametro senza valore di default è scelto a runtime.
- **In C e C++** una lunga tabella di costanti, come quella delle cipher suite, è ciò che il programma conosce, non ciò che usa: il contesto dell'evidenza finisce con `in a table`.
- **In Swift** sono riconosciute anche le funzioni di C, come `CC_SHA256` e `SecKeyCreateSignature`. Un nome come `.sha256` significa qualcosa solo come argomento di una chiamata che chark conosce.
- **I test** sono saltati.
- **Le copie delle dipendenze** (`node_modules`, `vendor`, `site-packages`…) sono saltate, e un avviso le conta. Per leggere anche quelle:

```yaml title="chark-server.yml"
plugins:
  source-crypto: {dependencies: true, tests: false}
```

### Quale libreria viene chiamata { #called }

Nel codice sorgente e nelle classi Java chark collega ogni chiamata al componente chiamato, così il [piano post-quantum](post-quantum.md) può dire cosa aggiornare. Il componente deve essere nella scansione, e visibile da quel file: in un lock file o in un manifest della sua directory o di una superiore, oppure nello stesso archivio.

```sh
chark report SCAN_ID -f chark-json | jq '.components as $c | .cryptoAssets[] | .name as $n | .evidence[]? | select(.library)
  | {algorithm: $n, location, line, api, library: (.library as $l | $c[] | select(.id == $l) | .name + " " + .version)}'
```

Una libreria sbagliata è peggio di nessuna, quindi non si dice nulla quando:

- più di un pacchetto è adatto, o il posto più vicino ne ha più versioni;
- il codice non nomina il pacchetto, come spesso in C# e Ruby, dove una classe è nota solo per il suo nome;
- il linguaggio è C, C++ o Objective-C, o il pacchetto viene da CocoaPods;
- è un binario Go: lì i moduli hanno già `provides`.

### Librerie di Python e JavaScript { #libraries }

| | Python | JavaScript, TypeScript |
|---|---|---|
| Generali | pyca/cryptography, PyCryptodome (`Crypto`, `Cryptodome`), M2Crypto, pyOpenSSL, oscrypto, Tink | crypto-js, crypto-es, node-forge, sjcl, asmcrypto.js, jsrsasign, noble, `@stablelib`, `@oslojs/crypto`, tink-crypto, expo-crypto |
| Della piattaforma | `hashlib`, `hmac`, `ssl`, `crypt` | `crypto`, `tls` e `https` di Node.js, react-native-quick-crypto, crypto-browserify e le sue parti, Web Cryptography, Bun |
| libsodium | PyNaCl, pysodium, libnacl | libsodium-wrappers, sodium-native, sodium-universal, sodium-plus, TweetNaCl |
| Password e derivazione | bcrypt, argon2-cffi, scrypt, passlib, pwdlib, Flask-Bcrypt, Werkzeug, Django, hkdf, pyotp | bcrypt, bcryptjs, argon2, hash-wasm, scrypt-js, secure-password, futoin-hkdf, `@panva/hkdf`, bip39, speakeasy, otpauth, otplib |
| Token e sessioni | PyJWT, python-jose, joserfc, Authlib, jwcrypto, pyjwkest, itsdangerous | jsonwebtoken, jose, node-jose, jws, fast-jwt, jwt-simple, njwt, express-jwt, koa-jwt, passport-jwt, `@nestjs/jwt`, `@fastify/jwt`, paseto, `@hapi/iron`, iron-session, cookie-signature, keygrip |
| Hash | pysha3, blake3, siphash24, gmssl | hash.js, sha.js, jsSHA, js-sha3, js-sha256, js-sha512, keccak, blakejs, blake2, blake3, spark-md5, ts-md5, object-hash, hasha |
| Cifrari e RSA | pyaes, pyDes, tgcrypto, rsa | aes-js, des.js, cryptr, simple-crypto-js, node-rsa, jsencrypt, sm-crypto, gm-crypto |
| Curve ellittiche | ecdsa, fastecdsa, starkbank-ecdsa, coincurve, eth-keys, eth-account, web3, py_ecc | elliptic, secp256k1, eccrypto, eciesjs, ed2curve, curve25519-js, ethers, viem, web3-utils, ethereum-cryptography |
| Messaggi, chiavi e dispositivi | PGPy, paramiko, asyncssh, signxml, xmlsec, pysaml2, python3-saml, pyHanko, endesive, josepy, aioquic, python-pkcs11, PyKCS11, AWS Encryption SDK | OpenPGP.js, xml-crypto, xmldsigjs, node-saml, passport-saml, PKI.js, acme-client, pkcs11js |
| WebAuthn, COSE e cloud | webauthn, fido2, cwt, pycose, Azure Key Vault, Google Cloud KMS, hvac | `@simplewebauthn/server`, AWS KMS, Azure Key Vault |
| Post-quantum e HPKE | liboqs-python, kyber-py, dilithium-py, pqcrypto, PySPX, pyhpke | `@noble/post-quantum`, mlkem, crystals-kyber, `@oqs/liboqs-js`, liboqs-node, sphincs, `@hpke` |

- **Le librerie che una pagina carica** senza import sono riconosciute dal nome globale, come `CryptoJS`, `forge` o `sjcl`.
- **Gli identificatori delle firme XML**, come `http://www.w3.org/2000/09/xmldsig#rsa-sha1`, sono riconosciuti in qualsiasi testo e in ogni linguaggio. Lo sono anche i nomi dei protocolli Noise e gli algoritmi di AWS KMS, Google Cloud KMS e del motore transit di Vault: `RSASSA_PSS_SHA_256`, `EC_SIGN_P256_SHA256`, `aes256-gcm96`.
- **I numeri di WebAuthn**, come `alg: -7`, sono riconosciuti nei file che ne parlano.
- **Ciò che una libreria usa quando il codice non lo dice** è segnalato se è uguale in tutte le versioni comuni: `jwt.encode(claims, key)` è `HMAC-SHA-256`.
- Una libreria che usa la crittografia al suo interno, come requests o axios, non aggiunge nulla: la chiamata non dice con che cosa.

### Librerie di Java e Go { #libraries-java-go }

Per Java la tabella vale anche per le classi compilate, e per Go anche per i programmi.

| | Java, Kotlin, Scala | Go |
|---|---|---|
| Generali | API Java, Bouncy Castle, Tink, Commons Codec, Commons Crypto, Guava, Okio, Hutool, Cryptacular, cryptography-kotlin, web3j | Standard library, `golang.org/x/crypto`, Tink, CIRCL, `filippo.io`, cryptopasta, openssl |
| libsodium | lazysodium, Kalium, xsalsa20poly1305 | libsodium-go, sodium, `kevinburke/nacl` |
| Password e derivazione | jBCrypt, bcrypt e HKDF di `at.favre.lib`, argon2-jvm, Password4j, scrypt, Jasypt, Spring Security, Shiro, java-otp, totp, GoogleAuth, kotlin-onetimepassword | argon2id, `matthewhartstonge/argon2`, simple-scrypt, `GehirnInc/crypt`, `pquerna/otp`, scram |
| Token e sessioni | java-jwt, Nimbus JOSE+JWT, jjwt, jose4j, FusionAuth, SmallRye, Vert.x, Keycloak, jwt-scala, jpaseto, Fernet | golang-jwt, go-jose, jwx, `cristalhq/jwt`, `gbrlsnchs/jwt`, `kataras/jwt`, `pascaldekloe/jwt`, paseto, securecookie, fernet-go |
| Hash e cifrari | BLAKE3, siv-mode | sha256-simd, md5-simd, blake3, blake2b, SipHash, ChaCha20, CMAC, AES-SIV, Miscreant, sio |
| Curve ellittiche | eddsa, curve25519-java, bitcoinj | edwards25519, ed25519consensus, curve25519-voi, btcec, `decred/dcrd`, go-ethereum, gnark-crypto, blst |
| Messaggi e certificati | PGPainless, Santuario, OpenSAML, WSS4J, DSS, iText, OpenPDF, acme4j, Zip4j, libsignal | go-crypto e gopenpgp di ProtonMail, age, minisign, goxmldsig, saml, go-cose, pkcs7, go-pkcs12, lego, CertMagic |
| Reti | JSch, sshj, Apache MINA SSHD, OkHttp, Netty, Vert.x | `crypto/tls`, `x/crypto/ssh`, go-libp2p, quic-go, `flynn/noise` |
| Dispositivi e cloud | Android Keystore e Jetpack Security, SQLCipher, WebAuthn di Yubico, webauthn4j, AWS KMS ed Encryption SDK, Azure Key Vault, Google Cloud KMS | pkcs11, crypto11, go-tpm, go-webauthn, AWS KMS, Azure Key Vault, Google Cloud KMS |
| Post-quantum e algoritmi nazionali | liboqs-java, Bouncy Castle | CIRCL, `filippo.io/mldsa`, `filippo.io/hpke`, liboqs-go, gmsm |

- **I moduli che hanno cambiato nome**, come `dgrijalva/jwt-go` o `square/go-jose`, sono riconosciuti come quello attuale, e in Java lo sono anche le copie sotto un altro package.
- **I metodi di una variabile** sono riconosciuti se il file ne dice il tipo.
- **I nomi dell'API Java**, come `"AES/GCM/NoPadding"` o `"HmacSHA256"`, sono riconosciuti anche dove nessuna chiamata è vicina: passano a un'altra classe del progetto. Quelli che sono solo confrontati non lo sono.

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

## Limiti { #limits }

- Un programma Go con `crypto/tls` contiene quasi tutti gli algoritmi della standard library, anche quelli vecchi: collegato non significa eseguito.
- Per Java e Go l'artefatto compilato dice più del sorgente: contiene anche le dipendenze. Nel codice sorgente una libreria fuori dalla tabella non è vista, e nemmeno un algoritmo che il progetto implementa da sé, come Diffie-Hellman con `pow()`. In C, C++, C#, Java, Kotlin, Swift e Dart lo è se la funzione o la classe ne ha il nome: `blowfish_encrypt`, `class RC4`, `CSHA1::Write`. In Swift e Dart si vedono solo i tipi. Altri linguaggi, come Erlang e Perl, non vengono letti: un avviso ne conta i file. Come chark si [confronta con altri strumenti](../concetti/accuratezza.md#cryptography).
- Da un file all'altro chark segue solo una costante con un unico valore che è un testo, e una funzione che passa il suo parametro direttamente a una libreria. Non segue ciò che una funzione restituisce, il metodo di un oggetto la cui classe non è scritta nella chiamata, due funzioni in fila, l'export predefinito di un modulo, i pacchetti di un monorepo e i percorsi brevi di `tsconfig.json`. Negli altri linguaggi i nomi sono seguiti solo dentro un file. Ciò che non è seguito, o è letto da un file o dalla configurazione, è segnalato come scelto a runtime dove si chiama la libreria. Le cipher string come `HIGH` non vengono espanse.
- I file `.p7b` e BKS non vengono letti.
