# Secure Software Development Lifecycle Checklist

## Design

- [ ] Define application scope and data classification.
- [ ] Identify trust boundaries and sensitive assets.
- [ ] Complete the threat-model template.
- [ ] Define authentication and authorization requirements.

## Development

- [ ] Use framework-supported input validation and output encoding.
- [ ] Enforce authorization on the server side.
- [ ] Use safe error handling without exposing secrets.
- [ ] Store secrets in environment or managed secret storage, never in source.
- [ ] Keep dependencies minimal and review licenses.

## Verification

- [ ] Run unit and integration tests.
- [ ] Run static analysis appropriate to the selected language.
- [ ] Review dependency advisories.
- [ ] Test authorization boundaries using local test accounts.
- [ ] Confirm logs and test artifacts contain no secrets or personal data.

## Release

- [ ] Review configuration and deployment assumptions.
- [ ] Record component versions and test results.
- [ ] Document findings, fixes, and accepted limitations.
- [ ] Review screenshots and artifacts for sensitive data.

## Local CI example

The repository's workflow may run static checks and dependency review for a sample application once its language and package manager are selected. Do not add a workflow that claims to test an application that is not present.

## Status

Checklist drafted. No application code or security test results are included in this project yet.
