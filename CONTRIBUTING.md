# Contributing

Bugs and proposals are [issues](https://github.com/joeg-ita/chark/issues); for a vulnerability see [SECURITY.md](SECURITY.md). For a large change open an issue first.

```sh
make db-up    # PostgreSQL for the tests, in a container
make check    # what a change must pass
```

- Every feature has its tests, and no test uses the Internet.
- Code and comments are in English. The pages in `docs/content` are in English and in Italian, updated with the code.
- Add a line to "Unreleased" in [CHANGELOG.md](CHANGELOG.md) if who uses chark will notice the change.

The rules of the project are in [Development](https://joeg-ita.github.io/chark/sviluppo/). What you contribute is under the [Apache License 2.0](LICENSE).
