# Local Secure Software Verification Checklist

**Status:** Procedure only; no application has been tested.
**Scope:** Owned source code and local test environment.

## Before review
- [ ] Confirm repository and application are owned or explicitly authorized.
- [ ] Use synthetic test data only.
- [ ] Confirm no production secrets or customer records are present.
- [ ] Record language, runtime, framework, and dependency versions.

## Source review
- [ ] Validate all untrusted input at server-side trust boundaries.
- [ ] Use context-aware output encoding.
- [ ] Enforce authorization on every protected server-side action.
- [ ] Use parameterized database access.
- [ ] Use maintained password-hashing libraries for password storage.
- [ ] Avoid secrets in source, logs, fixtures, and error messages.
- [ ] Apply safe error handling without stack traces in user responses.
- [ ] Review file upload type, size, and storage boundaries if uploads exist.
- [ ] Review dependency age, known advisories, and update path.
- [ ] Confirm debug mode is disabled in release configuration.

## Local verification
Run only the tools appropriate to the project:
1. Unit tests.
2. Static analysis / linter.
3. Dependency audit.
4. Secret scan.
5. Authorization tests with synthetic users and roles.
6. Input-validation tests with harmless boundary values.
7. Log review to confirm secrets and personal data are not recorded.

## Results record
| Check | Tool/version | Command or method | Result | Evidence |
|---|---|---|---|---|
| Unit tests | TBD | TBD | Not run | None |
| Static analysis | TBD | TBD | Not run | None |
| Dependency audit | TBD | TBD | Not run | None |
| Secret scan | TBD | TBD | Not run | None |
| Authorization tests | TBD | TBD | Not run | None |
| Log review | TBD | TBD | Not run | None |

## Release gate
Do not claim the application is secure merely because this checklist is complete. Record the exact test scope, unresolved findings, exceptions, and retest evidence. Current status: **Not executed**.
