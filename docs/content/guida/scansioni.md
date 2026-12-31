---
title: "Scan jars, wheels, Go binaries, repositories and images"
description: "Which files, languages, lock files, archives and container images chark reads, how to scan them, and what to do when something cannot be identified."
---

# What can be scanned

```sh
chark scan app.ear                                        # a file
chark scan ./my-repo                                      # a directory
chark scan https://github.com/joeg-ita/chark --ref v1.2   # a repository, cloned by the server
chark scan docker://ghcr.io/acme/shop:1.2                 # an image, downloaded by the server
chark scan --target api                                   # the repository registered in the target
```

An argument with `docker://` is an [image](#images), another with `://` is a git URL, any other is a local path.

## Ecosystems { #ecosystems }

| Ecosystem | What is read |
|---|---|
| **Java, Kotlin, Scala** | jar, war, ear, sar, hpi/jpi and aar nested at any level; jars shaded into fat jars; `MANIFEST.MF`; `pom.xml` with properties, dependencyManagement and the parents and BOMs in the same repository; `gradle.lockfile`. |
| **Go** | Build information of the binaries (ELF, PE, Mach-O): modules, replacements, version of the standard library; `go.mod`. |
| **Python** | `METADATA` and `PKG-INFO`, also inside wheels; `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`; `pyproject.toml`, `Pipfile`, `setup.cfg`, `setup.py`. |
| **JavaScript, TypeScript** | `package-lock.json` v1–v3, `npm-shrinkwrap.json`, `yarn.lock` (Yarn 1 and later), `pnpm-lock.yaml`, `bun.lock`, `deno.lock`; packages installed in `node_modules`; `package.json`. |
| **C#, .NET** | `*.deps.json` of the published applications, `packages.lock.json`, `project.assets.json`, `packages.config`, `.nuspec` in the packages; the assemblies (`.dll`, `.exe`); `.csproj`, `.fsproj` and `.vbproj` with `Directory.Packages.props`. |
| **C, C++** | Conan: `conan.lock`, `conanfile.txt`. vcpkg: `vcpkg.json`, list of the installed packages. The ports kept in the repository count with their version. |
| **PHP** | `composer.lock`, `vendor/composer/installed.json`; `composer.json`. |
| **Rust** | `Cargo.lock`; binaries (ELF, PE, Mach-O), see below; `Cargo.toml`. |
| **Ruby** | `Gemfile.lock`, `gems.locked`, installed gems, `.gem` files; `Gemfile`, `*.gemspec`. |
| **Dart, Flutter** | `pubspec.lock`. |
| **Swift, Objective-C** | `Package.resolved` of the Swift Package Manager and of Xcode, `Podfile.lock` of CocoaPods. |
| **Elixir, Erlang** | `mix.lock`, `rebar.lock`. |
| **GitHub Actions** | The actions that the workflows use, as development dependencies. |

Zip and tar archives are opened wherever they are. Another ecosystem is a [plugin](../plugins/scrivere.md) away.

What a manifest asks for is not what gets installed. A `package.json`, `Cargo.toml`, `composer.json`, `Gemfile` or `pyproject.toml` is read only if its lock file is missing: it gives the direct dependencies, and the version only if it is exact. A warning says `no lock file`, and [`--fail-on`](vulnerabilita.md#unchecked) exits with `2`. A .NET project, too, gives only its direct packages.

!!! note "Dependencies of the dependencies in Maven"
    A `pom.xml` names only the direct ones. To have them all scan the built artifact, or turn on `plugins.java.resolve_transitive`: the server reads the POMs from Maven Central, or from your `repository_url`. This uses the network.

## Tests { #tests }

A lock file or a library in a directory of the tests (`test`, `tests`, `testdata`, `fixtures`, `spec`…) is not shipped. Its components are listed with the scope `excluded` and the property `chark:test`, and do not count for `--fail-on`. `scan.mark_tests: false` treats them as the others.

!!! warning "C and C++: the most common libraries"
    No public database has the packages of Conan and vcpkg. chark knows the names in the NVD of about 220 libraries, such as OpenSSL, zlib and curl, and [compares those](vulnerabilita.md#cpp). The others are named in a warning as not checked, and `--fail-on` exits with `2`. To accept it, exclude those files or turn off the plugin `cpp`.

!!! note "Rust binaries"
    A program built with [cargo-auditable](https://github.com/rust-secure-code/cargo-auditable) has the whole list of its crates. In the others chark finds those named in the messages of the program: usually many, never certainly all. If the build removed the paths, none.

!!! note "Jars without metadata"
    A jar without Maven metadata gets its groupId from a table (Bouncy Castle, Tink, Spring…) that you can extend with `plugins.java.groups`. With `central_lookup: true` the server looks for it by SHA-1 on Maven Central: this uses the network. Libraries copied under another package are recognized too, but usually without a version.

## Targets

A scan belongs to a target of the project. If you do not give `--target`:

- a git URL goes to the target that has that repository;
- an image of a registry goes to that with its name and `-image`: `ghcr.io/acme/shop:1.2` becomes `shop-image`;
- otherwise the name comes from the repository, the directory, or the file without extension: `App.jar` becomes `app`.

A missing target is added. Use `--target` when the name of the file has the version in it: `app-1.2.3.jar` would make a target for each version.

```sh
chark target create api --repo https://github.com/acme/api --ref main
chark target list
```

## Container images { #images }

```sh
chark scan docker://alpine:3.20                                   # Docker Hub, if there is no registry
chark scan docker://ghcr.io/acme/shop@sha256:… --platform linux/arm64
docker save shop:1.2 -o shop.tar && chark scan shop.tar           # without a registry
```

chark scans the files that a container would see: what a higher layer deletes or replaces is not in the results. The archives of `docker save` (also of Podman, Buildah and Skopeo) and those with the OCI layout are recognized by themselves; save one image at a time.

Besides the libraries of the application, it reads the packages of the distribution:

| Packages | Distributions |
|---|---|
| **deb** | Debian, Ubuntu, and the "distroless" images. |
| **apk** | Alpine, Wolfi. |
| **rpm** | Red Hat Enterprise Linux and UBI, Rocky Linux, AlmaLinux, Fedora, SUSE and the others with an RPM database. |

Not all of them have [vulnerability data](vulnerabilita.md#distributions). The same packages are read in a directory with the files of a system.

- **What comes from a package**: a Python library installed by a package of the distribution has the property `installedBy`, and its vulnerabilities are those of the package. The distribution corrects them without changing the version.
- **Certificates of the distribution**: the certificates and public keys of its packages, as those of the public authorities, are not in the CBOM: the property `crypto.trustedByDistribution` of the image says how many. Private keys always are.
- **Default platform**: `linux/amd64`, if the image has many.
- **Private registries**: a token for the host, as for git: `chark git-credential set ghcr.io -u USER`. For Docker Hub the host is `docker.io`.

The configuration of the image is read only for platform, date and labels: chark does not look for passwords in its variables.

## What is not sent

A directory is packed by the client without the paths in `exclude` of `chark.yml` (`.git`, `.hg` and `.svn` by default). The project can exclude more with `chark project update shop --exclude 'testdata/**'`. Symbolic links are not followed.

## Git repositories

The server clones only over `https`, with depth 1, and connects only to public addresses unless `git.private_hosts` says otherwise. For a private repository, set a token for its host:

```sh
chark git-credential set github.com      # asks for the token
```

Submodules and Git LFS files are not downloaded: the scan says so in a warning. See the [security model](../operazioni/sicurezza.md).

## Limits

| Limit | Default | Key |
|---|---|---|
| Size of an upload | 2 GiB | `uploads.max_size` |
| Compressed layers of an image | 2 GiB | `images.max_size` |
| Duration, clone included | 30 minutes | `scan.timeout` |
| Nesting of archives | 8 | `scan.max_depth` |
| Size of a file, of a nested archive | 512 MiB, 1 GiB | `scan.max_file_size`, `scan.max_nested_size` |
| Total bytes read | 8 GiB | `scan.max_total_bytes` |
| Memory of a scan | 2 GiB | `scan.max_memory` |

A project or a scan can only lower them.
