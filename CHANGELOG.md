# Changelog

The versions follow [Semantic Versioning](https://semver.org/). Before 1.0.0 a minor version can change the API, the configuration and the format `chark-json`: the changes that need an action are marked **Breaking**. The database is migrated by the new version; to go back, restore a backup.

## Unreleased

## 0.4.0 (2026-12-31)

From the inventory to the migration: which library to upgrade and what it changes, which keys to replace first, and what is urgent for you. And a way to try chark with one command, without a server.

To upgrade:

- The server migrates the database when it starts, and then reads the results again for the new searches: some minutes, while it works. Make a [backup](docs/content/operazioni/esercizio.md) first: version 0.3.0 does not open a database that was migrated.
- Scan again to know which library the code calls, the modules of a repository and the keys of the certificates. The earlier results do not have them.
- A policy about post-quantum cryptography can begin to fail when a deadline passes, also without a new scan. CNSA 2.0 has one on 31 December 2026.

What is new:

- `chark-server try PATH` scans once and writes the reports, without a database, an account or a server. With `--vulns` it downloads only the public data about the ecosystems found, and keeps nothing. See the [guide](docs/content/guida/prova.md).
- `chark simulate`, `POST …/scans/{scan}/simulate` and the page Upgrades of a scan: what would change with other versions of the components, in the vulnerabilities and in the post-quantum plan. Without versions it suggests, for each component, the lowest one known to solve its vulnerabilities or to have the algorithms that the plan needs. See the [guide](docs/content/guida/simulazione.md).
- `chark trust`, `GET /trust` and the page Trust: which targets of any project share a key, which certificates a key signed, and in which order to replace those that a quantum computer breaks without breaking who relies on them. See the [guide](docs/content/guida/fiducia.md).
- `chark context`, `…/context` in the API: a project says what its cryptography protects, with a reason and a day on which the statement expires. A hash that only names files goes to the end of the plan, and is no longer a regression for `chark diff`; an exchange of keys for data that must stay secret beyond the deadline comes first, as late. The verdicts of the profiles do not change. See the [guide](docs/content/guida/contesto.md).
- `chark search crypto`, `GET /search/crypto` and the page Search: which targets of any project use an algorithm, a certificate or a key, by name, by what a quantum computer means for it, by the library that the code calls, or by fingerprint.
- `chark pqc`: the plan of a repository says how to do each step, which was missing: the version of the libraries to upgrade to, first of those that the code calls, or that no known version is enough. In `chark-json` a step has `libraries`.
- `chark pqc` and the `html` format: the plan of a repository with more modules has a step for each of them, with the libraries that it can use. A module is a directory with a manifest, such as `package.json` or `pom.xml`, or with a lock file. In `chark-json` a step has `module`, and `metadata.modules` is the list.
- The reports, the comparisons and the policies say what is allowed today for post-quantum cryptography, no longer on the day of the scan: a deadline that has passed counts also without a new scan, so a policy can begin to fail. The profiles are those of the scan, as this version of the server has them. The results that are stored do not change.
- Cryptography: the evidence of a use says which library the code calls. In `chark-json` it has `api` and `library`, the ID of the component.
- In `chark-json` a step of the post-quantum plan has `ready`, the libraries that have already what it asks for, and `upgrades`, the versions that would.
- In `chark-json` a certificate has `keyFingerprint`, `keyId`, `issuerKeyId`, and `proof`, what it takes to check who signed it.
- In `chark-json` the assets and the steps of the post-quantum plan have `harmless` and `actBy`, the steps `exposure`, and `pqc.context` is what the project declares. A policy can read them: the example `release.rego` no longer warns of what is `harmless`.

## 0.3.0 (2026-12-30)

Mostly cryptography in the source code: four more languages, many more libraries, and a [measure](docs/content/concetti/accuratezza.md#cryptography) on 19 projects. The database is not migrated.

- **Breaking**: if `vulndb.ecosystems` is in your configuration file, add `hex` and `swift`. Then run `chark-server vulndb update`: until then what is found there is not checked.
- New ecosystems: Swift (`Package.resolved` of the Swift Package Manager and of Xcode), Elixir and Erlang (`mix.lock`, `rebar.lock`), compared with the advisories of OSV.
- Cryptography in the source code of Swift, Objective-C, Dart and Elixir: CryptoKit, CommonCrypto and Security of Apple, `:crypto` and `:public_key` of Erlang, and about 150 libraries. The [guide](docs/content/guida/crittografia.md) has the list.
- Cryptography: `crypto-libraries` knows the algorithms of about 700 packages, up from the most common ones: every library recognized in the source code, and OpenSSL, GnuTLS, NSS, Libgcrypt, Nettle, libsodium, Mbed TLS and wolfSSL as packages of Debian, Ubuntu, Fedora, Red Hat, SUSE and Alpine. A warning names the packages that seem cryptographic and are not known.
- Go: `github.com/go-crypt/x`, `github.com/ProtonMail/bcrypt`, `github.com/pjbgf/sha1cd` and the curve of `github.com/go-webauthn/x` are recognized.
- C and C++: wolfCrypt, the PSA API of Mbed TLS, GnuTLS, Nettle, NSS, PKCS #11, Botan, Crypto++, liboqs, s2n-tls, Qt and GLib are recognized, and almost all the names of OpenSSL, libsodium, Libgcrypt, CNG and CommonCrypto. The functions of the single ciphers say the mode too: `DES_ecb3_encrypt` is `3DES-ECB`, before it was `DES`.
- C, C++ and C#: the algorithms that a project implements by itself are found by the name of the function or of the class, such as `blowfish_encrypt` and `class RC4`, once for each file. The functions of C declared in C# with `extern` are recognized. The lists of cipher suites of OpenSSL are read, also where they are only a text: `ECDHE-RSA-AES128-GCM-SHA256:!RC4`. libsecp256k1, libargon2, libssh, libssh2, SSH.NET, Chaos.NaCl, the hashes of IdentityServer and the Diffie-Hellman parameters of `SSL_CTX_set_tmp_dh` and `SSL_CTX_set_dh_auto` are recognized.
- C#, PHP, Ruby and Rust: about 100 more libraries, among them ASP.NET Core Data Protection, NSec, Pkcs11Interop, web-token, Laravel, Symfony, Rails, Lockbox, net-ssh, rustls, rcgen, russh, sequoia-openpgp and the post-quantum crates. The [guide](docs/content/guida/crittografia.md) has the list.
- Rust: `Encryptor<Aes256>` and `Ctr128BE<Aes128>` say the mode: `AES-256-CBC`, `AES-128-CTR`. The ciphers, the hashes and the versions of TLS of the `openssl` crate are all recognized.
- JavaScript: `schnorr` of noble is `Schnorr`, before it was `EC-secp256k1`; KangarooTwelve, TupleHash, ParallelHash, BLAKE, ristretto255 and decaf448 are recognized.
- Java and Kotlin: the names of the Java API are recognized also where they are given to another class: `"SHA256withRSA"` in a constant, a table or an argument. The constants of Android `KeyProperties`, the sums of constants and the templates of Kotlin are read: `KEY_ALGORITHM_AES + "/" + BLOCK_MODE_GCM + …` is `AES-GCM`. `SecretKeySpec`, the parameters of keys and signatures, the enabled protocols and suites, the mechanisms of SASL, the classes that extend one of a library and the algorithms that a project implements by itself are recognized. New libraries: Android Keystore, Jetpack Security, SQLCipher, Bouncy Castle FIPS and TLS, WebAuthn, one-time passwords, ACME and the signature of PDF.
- Python, JavaScript, Go, Rust and C#: WebAuthn, COSE, signed XML and PDF, one-time passwords, ACME, PKCS #7 and #12, Noise, QUIC, and the keys of AWS KMS, Azure Key Vault, Google Cloud KMS and Vault. The numbers of WebAuthn (`alg: -7`) and the names of the cloud services are read in every language.
- Python and Go: almost all the names of pyca/cryptography, PyCryptodome, the standard library of Go and `golang.org/x/crypto` are recognized, among them KangarooTwelve, TurboSHAKE, cSHAKE and HPKE.
- JavaScript, TypeScript, Python, Java, Kotlin and PHP: the name of an algorithm is followed from a file to another, if it is a constant (`createHash(HashType.SHA256)`) or the argument of a function of the project that gives it to a library (`digest("sha256", data)`). In every language the calls to such a function in its own file are found too.
- PHP: `hash('xxh128', …)` and the other checksums that are not for cryptography are no longer reported as chosen at run time. Python: the first constant of a class is read.
- C#: a class named `BCrypt` that calls the API of Windows is no longer reported as bcrypt. Go: `github.com/jzelinskie/whirlpool` is recognized. C: a function such as `mz_crypt_pbkdf2` is recognized as PBKDF2.
- The names of some findings are more precise, so a comparison with a scan of an earlier version can show an algorithm removed and another added in the same place.

## 0.2.0 (2026-12-29)

Mostly corrections found by comparing chark with four other scanners on 100 open source projects. The database is not migrated. Upgrade the server and the clients together: `--fail-on` needs both to know what was not checked.

- **Breaking**: `--fail-on` exits with `2` also when some components have no exact name or version, or when there was nothing to check. Before, it exited with `0` with a warning or none. `--allow-unchecked` accepts it. `chark diff --fail-on` does the same if there are more such components than before.
- **Breaking**: if `vulndb.ecosystems` is in your configuration file, add `pub` and `github`. Then run `chark-server vulndb update`: until then what is found there is not checked.
- New ecosystems: Dart and Flutter (`pubspec.lock`), CocoaPods (`Podfile.lock`, listed but not checked) and the actions of the GitHub workflows.
- New files: `bun.lock`, `deno.lock`, the packages installed in `node_modules`, the .NET assemblies, `pyproject.toml`, `Pipfile`, `setup.cfg` and `setup.py`. The ports of vcpkg kept in a repository. A `package.json`, `composer.json`, `Cargo.toml` or `Gemfile` without its lock file is read, with a warning.
- Maven: the parents and the BOMs in the same repository are applied. `plugins.java.resolve_transitive` adds the dependencies of the dependencies; it uses the network and is off by default. More libraries without metadata are recognized.
- Vulnerabilities: new sources FriendsOfPHP and ruby-advisory-db (`vulndb.friendsofphp_url`, `rubysec_url`). An advisory about many CVEs becomes a vulnerability for each. An advisory with a malformed version no longer hides the others. A project with the name of a malicious package is no longer reported as such.
- What is only in the directories of the tests does not count for `--fail-on`: `scan.mark_tests: false` goes back to the previous behaviour.
- Cryptography: the padding of `openssl_public_encrypt` and `openssl_private_decrypt` in PHP is read; the value of a parameter no longer comes from another function; fewer false positives in C and C++; large JavaScript files take a fifth of the time; `plugins.source-crypto.max_size`. The same scan always gives the same properties of an algorithm.
- Sending a directory or a file to the server is faster, and so is the end of the wait for the scan. A server on the same machine gets the directories up to 512 MiB without compression.
- `chark --version` and `chark-server --version`.

## 0.1.0 (2026-12-29)

The first version. chark finds the components, the cryptography and the vulnerabilities of what you release, in one pass, and says what to migrate to post-quantum algorithms and until when.

- **Server and client**: the server runs the scans and keeps the results in PostgreSQL; the command `chark` and the [web interface](https://joeg-ita.github.io/chark/guida/web/) use it. Projects, targets, roles, API keys, audit.
- **What it reads**: archives nested at any depth, Go and Rust binaries, wheels, lock files and git repositories of the ten most used languages, and container images with the packages of the distribution.
- **Reports**: CycloneDX 1.7 (SBOM and CBOM), SPDX 2.3, SARIF, OpenVEX, HTML and a plan for the post-quantum migration with the deadlines of NIST, EU, BSI and CNSA 2.0.
- **Cryptography** from bytecode, binaries, source code, configurations, certificates, keys and keystores.
- **Vulnerabilities** from a local copy of OSV, CISA KEV, EPSS, NVD and EUVD, also as of a past date and without the internet. The server checks the last results again when the data changes, and tells the webhooks.
- **Rules**: policies in Rego of the project and of the server, exceptions with an end, comparison of releases, `--fail-on` for the pipelines.
- **Access**: passwords, OpenID Connect and LDAP, with roles for the groups.
- **Installation** as a program, with Docker Compose or on Kubernetes with Helm. The archives and the image are signed, with their SBOM.

Not tried yet in a real environment: Active Directory (LDAP was tried with OpenLDAP), OpenID Connect providers other than Dex, webhooks towards Slack and Mattermost, more than one replica on Kubernetes, and the web interface in browsers other than Chrome. If something there does not work, open an [issue](https://github.com/joeg-ita/chark/issues).

From 0.1.0-rc.6 the program does not change. From an earlier candidate, make a backup before the upgrade: the database is migrated. The sections below say what changed in each one.

## 0.1.0-rc.6 (2026-12-29)

Sixth candidate for the first version: do not use it in production. The database does not change since 0.1.0-rc.5. Changes since then:

- `chark scan`, `sbom`, `cbom` and `pqc` end with the ID of the scan, on stderr: `chark report ID` writes it again in another format. `-q` and `--log-format json` leave it out.
- Web interface: the outcome of the policies no longer says that a scan was denied by a policy that only gave a warning.
- Documentation: images of the web interface, the browser in the quick start, and what a reverse proxy or an ingress needs for it.

## 0.1.0-rc.5 (2026-12-29)

Fifth candidate for the first version: do not use it in production. Make a backup before the upgrade: the database is migrated. Changes since 0.1.0-rc.4:

- People can log in with the password of an LDAP directory: new section `auth.ldap` of the configuration, `chark user create --ldap`, `chark user set-ldap`. Every 15 minutes the server reads again who has a session and logs out who is no longer in the directory.
- Roles by group, of the directory or of the identity provider (`auth.oidc.groups_claim`): `chark member set-group` on a project, `chark group set-role` on the server.
- Policies of the server, that every project must respect besides its own: `chark policy set --global`. A new administrative role, `security-admin`, writes them.
- Exceptions: a violation of a policy can be accepted until a day, with a reason. `chark exception add`; for the policies of the server only a `security-admin` can. In the API the result of the policies has `global` and `exception`.
- Web interface at `/ui/`: projects, scans with their results, search, policies, exceptions, users, groups and audit. It is on after the upgrade; `web.enabled: false` turns it off. For the login with the identity provider set `web.public_url`. It needs `https`.

## 0.1.0-rc.4 (2026-12-28)

Fourth candidate for the first version: do not use it in production. Make a backup before the upgrade: the database is migrated. Changes since 0.1.0-rc.3:

- Container images: `chark scan docker://alpine:3.20` downloads one from a registry, and the archives of `docker save` or with the OCI layout are recognized in the uploads. chark reads the packages of the distribution (deb, apk, rpm) and compares them with the advisories of Debian, Alpine, Red Hat, Rocky Linux and AlmaLinux; Ubuntu and Wolfi can be added. New section `images` of the configuration; in the API `image` in the request of a scan, and the kind `image`. After the upgrade run `chark-server vulndb update`, and add the new names if your configuration has `vulndb.ecosystems`.
- Each scan runs in a process of its own, with at most `scan.max_memory` (2 GiB): a file that exhausts the memory stops its scan and no longer the server. `scan.isolate: false` goes back to a single process.
- The projects take turns in the queue, and one can have at most half of it: `scan.project_queue`, `scan.project_workers`, `uploads.project_total`.
- Helm chart for Kubernetes, in `deploy/helm/chark`.
- The CBOM also covers source code: the plugin `source-crypto` finds what Python, JavaScript, TypeScript, C#, Java, Kotlin, Scala, Go, PHP, Ruby, Rust, C and C++ ask of the known cryptographic libraries, with file and line. A repository that had an empty CBOM now has assets: the policies and the comparisons between scans see them as new.
- For Python, JavaScript, Java and Go chark knows the main cryptographic libraries: the guide lists them. For Java also in the compiled classes, and for Go also in the programs. The CBOM of a Java or Go project can have more assets than before, without a change of the project.
- In Java bytecode the names composed at run time, such as `"PBKDF2With" + …`, are recognized.
- A warning says how many source files were not analyzed for cryptography, because they are of dependencies or of a language without rules.

## 0.1.0-rc.3 (2026-12-28)

Third candidate for the first version: do not use it in production. Make a backup before the upgrade: the database is migrated. Changes since 0.1.0-rc.2:

- `chark search component` and `chark search vulnerability` look in the last result of every target of the projects that you can see, with ranges of versions. After the upgrade the server reads the results it already has, some minutes at most.
- Webhooks: a project tells a chat or a program when a target gets new vulnerabilities, or known ones become more severe or exploited. `chark webhook`, five routes of the API and the section `webhooks` of the configuration; they need `secrets_key_file`.
- When the vulnerability data changes, the server checks again the last scan of each target: another outcome is a new scan, which the previous one can be compared with. `vulndb.recheck: false` turns it off. In the API a scan has `checkedAt` and `recheckOf`, and the kind of `createdBy` can be `system`.

## 0.1.0-rc.2 (2026-12-27)

Second candidate for the first version: do not use it in production. Changes since 0.1.0-rc.1:

- Ctrl-C while the client was requesting a scan left it running on the server: now it is canceled.
- The archives of a release are the same bytes also when they are built on a machine with another language. To rebuild those of 0.1.0-rc.1 set `LC_ALL=C`.

## 0.1.0-rc.1 (2026-12-27)

Candidate for the first version, to try the releases: do not use it in production.

- Server with an API and a client: projects, targets, roles, API keys, OpenID Connect, append-only audit.
- SBOM of nested archives, Go and Rust binaries, wheels and lock files, for the ten most used languages. CycloneDX 1.7 and SPDX 2.3.
- CBOM from Java bytecode, Go binaries, configurations, certificates, keys and keystores.
- Post-quantum plan with the deadlines of NIST, EU, BSI and CNSA 2.0.
- Vulnerabilities from a local copy of OSV, CISA KEV, EPSS, NVD and EUVD, also as of a past date and without the Internet.
- Reachability in Go binaries, OpenVEX documents, policies in Rego, comparison of releases.
- SARIF and HTML reports, external plugins over gRPC.
