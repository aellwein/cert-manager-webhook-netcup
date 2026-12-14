# Contributing

Thank you for your interest in cert-manager-webhook-netcup. This page describes how to propose a
change. The [development guide](docs/development.md) covers building and testing in more detail.

## Reporting bugs and requesting features

Open an issue on GitHub. Include the webhook version (image tag or commit), the Kubernetes and
cert-manager versions, the chart version, and the smallest configuration that shows the problem.
Remove the API key, the API password, and the customer number before you post anything.

For security problems, do not open a public issue. Follow [SECURITY.md](SECURITY.md) instead.

## Requirements for a change

- **Format and vet the code.** Run `gofmt -w .` and `go vet ./...`. CI runs `go vet` and fails on
  vet findings.
- **Keep the tests passing.** Run `go test ./...` before you push. The integration tests are skipped
  unless `NETCUP_API_KEY` and `NETCUP_TEST_DOMAIN` are set, see [development](docs/development.md).
- **Add tests for behavior changes.** A change to how the secret is read or how the API is selected
  needs a unit test in `main_test.go`.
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
