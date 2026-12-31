[![Artifact Hub](https://img.shields.io/endpoint?url=https://artifacthub.io/badge/repository/cert-manager-webhook-netcup)](https://artifacthub.io/packages/helm/cert-manager-webhook-netcup/cert-manager-webhook-netcup)
[![License](https://img.shields.io/github/license/aellwein/cert-manager-webhook-netcup)](https://github.com/aellwein/cert-manager-webhook-netcup/blob/main/LICENSE)
[![codecov](https://codecov.io/gh/aellwein/cert-manager-webhook-netcup/branch/main/graph/badge.svg)](https://codecov.io/gh/aellwein/cert-manager-webhook-netcup)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18099/badge)](https://www.bestpractices.dev/projects/18099)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/aellwein/cert-manager-webhook-netcup/badge)](https://scorecard.dev/viewer/?uri=github.com/aellwein/cert-manager-webhook-netcup)
[![GitHub release (latest SemVer)](https://img.shields.io/github/v/release/aellwein/cert-manager-webhook-netcup)](https://github.com/aellwein/cert-manager-webhook-netcup/releases/latest)

# cert-manager-webhook-netcup

A [cert-manager](https://cert-manager.io) webhook that solves [ACME DNS-01
challenges](https://cert-manager.io/docs/configuration/acme/dns01/) for domains hosted at
[netcup](https://www.netcup.eu).

## Quick start

1. Create a secret with your netcup credentials in the `cert-manager` namespace:

   ```sh
   kubectl create secret generic netcup-secret -n cert-manager --from-literal=api-key=<api-key>
   ```

   The legacy CCP API also needs `customer-number` and `api-password`. See
   [Getting started](docs/getting-started.md).

2. Install the webhook with Helm:

   ```sh
   helm install webhook-netcup oci://ghcr.io/aellwein/cert-manager-webhook-netcup/cert-manager-webhook-netcup \
     --namespace cert-manager
   ```

3. Configure an `Issuer` or `ClusterIssuer` that uses the `com.netcup.webhook` group and the
   `netcup` solver. See [Getting started](docs/getting-started.md#3-configure-an-issuer).

## Documentation

- [Getting started](docs/getting-started.md): install, first Issuer, first certificate.
- [Configuration](docs/configuration.md): secret keys, Issuer fields, Helm chart values, domains on
  different netcup backends, CNAME delegation.
- [Development](docs/development.md): build, test, and release.
- [Release notes](CHANGELOG.md): what changed in each release.

All documentation is in [docs](docs/README.md). To contribute, see [CONTRIBUTING.md](CONTRIBUTING.md).
To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Supported platforms

Release images are published as multi-architecture images for:

- linux/amd64
- linux/arm64
- linux/arm/v7
- linux/s390x
- linux/ppc64le
- linux/riscv64

## Disclaimer

I am in no way affiliated or associated with Netcup and this project is done in my spare time.

## License

[Apache 2.0 License](LICENSE)
