# Changelog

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
