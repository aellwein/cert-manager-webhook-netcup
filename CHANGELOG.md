# Changelog

## 1.2.4

- **Fixed:** the API server no longer logs an error for the group of the webhook. The webhook answers
  `/openapi/v2`, and puts every authenticated user into `system:authenticated`. Update of `cert-manager-webhook`
  to 0.1.2.

## 1.2.3

- **Fixed:** namespaces of a cluster with this webhook can be deleted again. The webhook did not answer `/apis`,
  so the API server took its group for stale (`NamespaceDeletionDiscoveryFailure`). Update of
  `cert-manager-webhook` to 0.1.1.

## 1.2.2

- **Changed:** the images for amd64, arm64, arm/v7 and ppc64le are based on `distroless/static`, as their binaries
  are static. They no longer carry libraries that the webhook never used, which security scans reported.

## 1.2.1

- **Fixed:** the REST API did not work at all: netcup ignores the `authorization` header in lowercase, which the
  webhook sent, and answered `Authentication token was not passed`.
- **Fixed:** when the REST API rejects the key, the error no longer says to remove `customer-number` and
  `api-password`, which the secret does not have then.

## 1.2.0

- **Changed:** the webhook is rewritten in Rust, on top of the `cert-manager-webhook` library, and calls both
  netcup APIs itself. The chart, the solver configuration and the images' platforms stay the same.
- **Changed:** the names of the solver config fields are case-sensitive.
- **Changed:** the images of all platforms are based on `distroless/cc`.
- **Fixed:** with the legacy CCP API, each challenge has a TXT record of its own. Before, a second challenge for
  the same name overwrote the value of the first one, and cleaning up removed whichever was there.

This release has not been tried against the real netcup APIs, only against stand-ins for them. If it does not
work for you, go back to 1.1.8 and open an issue.

## 1.1.8

### Changed

- Update cert-manager and kubernetes modules to v0.38.
- Pin container base images by digest and track them with Dependabot.

### Internal

- Add fuzz tests for netcup API response decoding.
- Cover the legacy API path and secret handling in tests.
- Upload coverage to Codecov.
- Publish OpenSSF Scorecard results from main.
- Analyze GitHub Actions workflows with CodeQL.
- Harden workflow permissions; add CI, CodeQL, and a security policy.
- Create the release as a draft with empty notes; attach the signed chart to the GitHub release.
- Let Dependabot target the default branch.
- Add a contributing guide and task-based documentation; add OpenSSF and Codecov badges to the README.
