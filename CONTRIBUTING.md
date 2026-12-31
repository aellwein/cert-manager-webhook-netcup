# Contributing

Thank you for your interest in cert-manager-webhook-netcup. This page describes how to propose a
change. The [development guide](docs/development.md) covers building and testing in more detail.

## Reporting bugs and requesting features

Open an issue on GitHub. Include the webhook version (image tag or commit), the Kubernetes and
cert-manager versions, the chart version, and the smallest configuration that shows the problem.
Remove the API key, the API password, and the customer number before you post anything.

For security problems, do not open a public issue. Follow [SECURITY.md](SECURITY.md) instead.

## Requirements for a change

- **Format and lint the code.** CI runs `cargo fmt --check` and Clippy, and fails on any finding.
- **Keep the tests passing.** Run `cargo test` before you push. CI runs the same tests on every pull
  request.
- **Add tests for behavior changes.** A change to how the secret is read or how records are written needs a
  test with the fake netcup APIs in `src/solver/tests/fake.rs`.
- **Add cases for a decoder change.** A change to how netcup's answers are decoded goes into
  `src/netcup/wire.rs`, extends its tests with bad input, and is run through the
  [fuzz tests](docs/development.md#fuzz-tests).
- **Keep the scope small.** One pull request should contain one logical change.
- **Describe the change.** Write a short commit message that says what changed and why.
- **Update the docs.** If a change affects the secret keys, the Issuer configuration, or the chart
  values, update the matching page in [docs](docs/README.md) and the chart README in the same pull
  request.

## Pull requests

1. Create a branch from `main`.
2. Make the change, with tests and documentation where needed.
3. Open a pull request against `main`.
4. The code owner (see [CODEOWNERS](.github/CODEOWNERS)) reviews the pull request. All required
   checks must pass before it is merged.

## Licensing

By contributing, you agree that your contribution is released under the
[Apache 2.0 License](LICENSE).
