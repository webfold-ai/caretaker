# Contributing

Thanks for considering a contribution. Issues and pull requests are welcome for
bug fixes, new persona/benchmark support, reliability, and documentation.

## Before opening a pull request

- Search existing issues and pull requests; describe the user-visible problem
  and expected behavior.
- Keep changes focused. Add or update a test when behavior changes.
- Never include real credentials, API keys, or private benchmark targets in
  commits or issue attachments.
- For dependency changes, explain why the dependency is needed and keep
  `Cargo.lock` updated.

## Development setup

```sh
cargo check --workspace --all-targets
cargo test --workspace --lib
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

`cargo test` runs with no network access — the persona/benchmark execution
paths that drive a real browser (via webfold's CDP tasks) or a real model
are not exercised in CI; those need a real target environment. See
[SECURITY.md](SECURITY.md) for what that implies before pointing spbench at
anything you don't control.

## Pull requests

Open a pull request against `main`. Include a concise summary, the commands
run and their outcomes, and sample output when it clarifies a change. CI must
pass before merge.

## Security reports

Do not report vulnerabilities in public issues or pull requests. Follow
[SECURITY.md](SECURITY.md) for private reporting.

## License

By contributing, you agree that your contribution is offered under the
repository's Apache-2.0 license.
