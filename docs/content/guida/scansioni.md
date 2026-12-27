# What can be scanned

```sh
chark scan app.ear                                        # a file
chark scan ./my-repo                                      # a directory
chark scan https://github.com/joeg-ita/chark --ref v1.2   # a repository, cloned by the server
chark scan --target api                                   # the repository registered in the target
```

An argument with `://` is a git URL, any other is a local path.

## Ecosystems { #ecosystems }

| Ecosystem | What is read |
|---|---|
| **Java, Kotlin, Scala** | jar, war, ear, sar, hpi/jpi and aar nested at any level; jars shaded into fat jars; `MANIFEST.MF`; `pom.xml` with properties and dependencyManagement; `gradle.lockfile`. |
| **Go** | Build information of the binaries (ELF, PE, Mach-O): modules, replacements, version of the standard library; `go.mod`. |
| **Python** | `METADATA` and `PKG-INFO`, also inside wheels; `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`. |
| **JavaScript, TypeScript** | `package-lock.json` v1–v3, `npm-shrinkwrap.json`, `yarn.lock` (Yarn 1 and later), `pnpm-lock.yaml`. |
| **C#, .NET** | `*.deps.json` of the published applications, `packages.lock.json`, `project.assets.json`, `packages.config`, `.nuspec` in the packages; `.csproj`, `.fsproj` and `.vbproj` with `Directory.Packages.props`. |
| **C, C++** | Conan: `conan.lock`, `conanfile.txt`. vcpkg: `vcpkg.json`, list of the installed packages. |
| **PHP** | `composer.lock`, `vendor/composer/installed.json`. |
| **Rust** | `Cargo.lock`; binaries (ELF, PE, Mach-O), see below. |
| **Ruby** | `Gemfile.lock`, `gems.locked`, installed gems, `.gem` files. |

Zip and tar archives are opened wherever they are. Another ecosystem is a [plugin](../plugins/scrivere.md) away. Container images are not read.

What a manifest asks for is not what gets installed. A `package.json`, `Cargo.toml`, `composer.json` or `Gemfile` without its lock file is not read; a .NET project gives only its direct packages.

!!! warning "C and C++: the most common libraries"
    No public database has the packages of Conan and vcpkg. chark knows the names in the NVD of about 220 libraries, such as OpenSSL, zlib and curl, and [compares those](vulnerabilita.md#cpp). The others are named in a warning as not checked, and `--fail-on` exits with `2`. To accept it, exclude those files or turn off the plugin `cpp`.

!!! note "Rust binaries"
    A program built with [cargo-auditable](https://github.com/rust-secure-code/cargo-auditable) has the whole list of its crates. In the others chark finds those named in the messages of the program: usually many, never certainly all. If the build removed the paths, none.

!!! note "Jars without metadata"
    A jar without Maven metadata gets its groupId from a table (Bouncy Castle, Tink, Spring…) that you can extend with `plugins.java.groups`. With `central_lookup: true` the server looks for it by SHA-1 on Maven Central: this uses the network. Libraries copied under another package are recognized too, but usually without a version.

## Targets

A scan belongs to a target of the project. If you do not give `--target`:

- a git URL goes to the target that has that repository;
- otherwise the name comes from the repository, the directory, or the file without extension: `App.jar` becomes `app`.

A missing target is added. Use `--target` when the name of the file has the version in it: `app-1.2.3.jar` would make a target for each version.

```sh
chark target create api --repo https://github.com/acme/api --ref main
chark target list
```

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
| Duration, clone included | 30 minutes | `scan.timeout` |
| Nesting of archives | 8 | `scan.max_depth` |
| Size of a file, of a nested archive | 512 MiB, 1 GiB | `scan.max_file_size`, `scan.max_nested_size` |
| Total bytes read | 8 GiB | `scan.max_total_bytes` |

A project or a scan can only lower them.
