# Secure Software Engineering — Project Pack

**Delivery state:** Secure development workflow prepared; sample application, scans, and tests not yet executed.
**Scope:** Owned sample code, local environment, and synthetic data only.

## 1. Objectives
- Define assets, trust boundaries, and security requirements before coding.
- Apply input validation, output encoding, safe error handling, and least privilege.
- Prevent secrets and personal data from entering source control.
- Run local automated checks and document findings accurately.

## 2. Secure development lifecycle
| Stage | Required activity | Evidence |
|---|---|---|
| Plan | Scope, data classification, security requirements | Project brief |
| Design | Threat model and trust-boundary diagram | Threat model |
| Build | Safe defaults, validation, authorization, dependency pinning | Code review |
| Verify | Unit tests, static checks, dependency audit | Tool output |
| Release | Configuration review, secret scan, release checklist | Release record |
| Maintain | Dependency updates, issue tracking, retest | Maintenance log |

## 3. Threat-model prompts
- What data is stored, processed, or transmitted?
- Which components and users are trusted?
- Where does untrusted input enter?
- What authorization checks protect each sensitive action?
- How are secrets stored and rotated?
- What logs could accidentally expose personal data or credentials?
- How can errors be handled without revealing internal details?
- What is the recovery plan if a dependency becomes vulnerable?

## 4. Minimum engineering controls
- Validate input at trust boundaries using allow-listed formats and length limits.
- Encode output for its destination context.
- Enforce authorization on the server side for every protected operation.
- Use parameterized database queries.
- Store passwords with a modern password-hashing function through a maintained library.
- Keep secrets in environment/secret-management systems, not source files.
- Pin and review dependencies; remove unused packages.
- Return generic user-facing errors and keep sensitive details out of logs.
- Use synthetic test data.
- Keep development, test, and production configuration separate.

## 5. Verification plan — not executed
| ID | Check | Expected result | Actual |
|---|---|---|---|
| SWE-01 | Input validation unit tests | Invalid inputs rejected safely | Not run |
| SWE-02 | Authorization tests | Unauthenticated/unauthorized requests denied | Not run |
| SWE-03 | Database query review | Parameterized queries used | Not run |
| SWE-04 | Secret scan | No committed secrets | Not run |
| SWE-05 | Dependency audit | Findings reviewed and triaged | Not run |
| SWE-06 | Error handling review | No stack traces or secrets exposed to users | Not run |
| SWE-07 | Logging review | No credentials or sensitive personal data in logs | Not run |

## 6. Sample release checklist
- [ ] Scope and data classification approved.
- [ ] Threat model reviewed.
- [ ] Authentication and authorization tests pass.
- [ ] Input validation and output encoding reviewed.
- [ ] Dependency audit completed and exceptions documented.
- [ ] Secret scan completed.
- [ ] Logs and error messages reviewed.
- [ ] Backup and rollback plan documented.
- [ ] Test evidence sanitized.
- [ ] Release approval recorded.

## 7. Safety boundaries
Only test applications and systems owned by the project or explicitly authorized. Do not scan public targets, exploit third-party services, or use real user data.

## 8. Completion gate
Do not label the sample application **Secure** based only on checklist completion. Use **Validated for the documented test scope** only after tests run, findings are addressed or accepted, and evidence is reviewed. Until then: **Workflow prepared / implementation pending**.
