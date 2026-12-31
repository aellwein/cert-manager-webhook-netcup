# Development

This page is for people who want to change the webhook, run its tests, or build its image.

## Build and test

The webhook is written in Rust, on top of
[cert-manager-webhook](https://crates.io/crates/cert-manager-webhook). Use the latest stable toolchain:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The tests run against in-memory fakes of the netcup and Kubernetes APIs and need no network access or
netcup account. The CI workflow in `.github/workflows/ci.yml` runs the three commands on every pull
request. `.github/workflows/audit.yml` checks the dependencies for known vulnerabilities every week.

The clients of the two netcup APIs are in `src/netcup/`. They cover both APIs as a whole, use nothing of the
webhook, and make up the library target of the package. What the solver does with them is in `src/solver/`. `cargo doc --document-private-items --open` shows their documentation.

## Integration test

One test runs against the live netcup REST API. It is skipped unless it is asked for, and needs both
variables:

```sh
NETCUP_API_KEY=<api-key> NETCUP_TEST_DOMAIN=example.com cargo test -- --ignored
```

It creates and removes a challenge record for `_acme-challenge.cert-manager-itest.<domain>` and does not
touch other records. Keep the key in your shell environment, not in the repository. Nothing tests the legacy
CCP API against netcup.

## Fuzz tests

The decoding of netcup's answers, in `src/netcup/wire.rs`, is covered by the fuzz targets in `fuzz/`. They
need a nightly toolchain and [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz). For example:

```sh
cargo +nightly fuzz run rest_response -- -max_total_time=60
cargo +nightly fuzz run legacy_response -- -max_total_time=60
```

The fuzzer stores an input that makes a target fail under `fuzz/artifacts/`. Fix the decoder, and add the
input to its tests.

## Build the image

The reusable workflow `.github/workflows/build_binaries.yml` tests and builds the binary for each platform,
and checks that its image, made with `util/Dockerfile`, starts. CI runs it for all platforms on every pull
request. `.github/workflows/build_image_for_arch.yml` runs it too, then packs the binaries into one image and
pushes it. During a release, the same workflow writes the image digest into `image.hash` in `values.yaml`
before the chart is published. The `main` branch keeps `image.hash` empty, so a chart installed from the
source uses `image.tag`.

For a test image of a branch, run one of the `build_develop_*.yml` workflows from it. It pushes the image
tag `develop` and the chart `0.0.0-dev`:

```sh
gh workflow run build_develop_arm64_and_amd64.yml --ref <branch>
```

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
3. Run the commands under [Build and test](#build-and-test) before you push.
4. Open a pull request. The code owner (see `.github/CODEOWNERS`) reviews it, and the checks must pass.

## Releasing

A release is a Git tag, for example `1.2.0`. Pushing a tag starts `.github/workflows/release.yml`.
Check the workflow run and the published image after the release.
