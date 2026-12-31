# Changelog

## Unreleased

- **Changed:** the webhook is rewritten in Rust, on top of the `cert-manager-webhook` library, and calls both
  netcup APIs itself.
- **Changed:** the images of all platforms are built from Rust and based on `distroless/cc`.
- **Changed:** the names of the solver config fields are case-sensitive.
- **Fixed:** with the legacy CCP API, each challenge has a TXT record of its own. Before, a second challenge for
  the same name overwrote the value of the first one, and cleaning up removed whichever was there.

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
