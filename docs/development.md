# Development

This page is for people who want to change the webhook, run its tests, or build its image.

## Build and test

The webhook is a Go module. Use the Go version in `go.mod`:

```sh
go vet ./...     # static checks
go test ./...    # unit tests
go build ./...   # compile everything
```

The unit tests do not need network access or a netcup account. The CI workflow in
`.github/workflows/ci.yml` runs `go vet`, `go test -v`, and `go build` on every pull request.

## Integration tests

`integration_test.go` runs against the live netcup REST API. The tests are skipped unless both
variables are set:

```sh
NETCUP_API_KEY=<api-key> NETCUP_TEST_DOMAIN=example.com go test -run Integration -v ./...
```

The tests create and remove TXT records under `_acme-challenge.cert-manager-itest.<domain>` and do not
touch other records. Do not put the API key into the repository or into a shell history you share.
Use an environment variable set in your own shell.

## Build the image

The image is built with [ko](https://ko.build) using the settings in `.ko.yaml`. The reusable workflow
`.github/workflows/build_image_for_arch.yml` runs `ko build` for one architecture. During a release, the
same workflow writes the image digest into `image.hash` in `values.yaml` before the chart is published.
The `main` branch keeps `image.hash` empty, so a chart installed from the source uses `image.tag`.

## Helm chart

The chart is in `charts/cert-manager-webhook-netcup`. To check it locally:

```sh
helm lint charts/cert-manager-webhook-netcup
helm template webhook-netcup charts/cert-manager-webhook-netcup --namespace cert-manager
```

The values are described in [Configuration](configuration.md#helm-chart-values).

## Making a change

1. Create a branch from `main`.
2. Make the change, and add or update tests for it.
3. Run `go vet ./...` and `go test ./...` before you push.
4. Open a pull request. The code owner (see `.github/CODEOWNERS`) reviews it, and the checks must pass.

## Releasing

A release is a Git tag, for example `1.1.8`. Pushing a tag starts `.github/workflows/release.yml`.
Check the workflow run and the published image after the release.
