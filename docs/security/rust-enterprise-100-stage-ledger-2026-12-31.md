# Rust Enterprise Engineering — 100-Stage Execution Ledger
Date: 2026-12-31
Repository: engmsa1-ai/cybersecurity-portfolio
Branch: migration/remove-typescript-rust-backend
Reviewed PR: #61
Reviewed head: 12b97ef8037cc4c8dae7330a9a11701a695e8249

## Scope and evidence rules

This ledger is the execution plan and evidence register for the next 100 engineering stages. A stage is marked VERIFIED only when its implementation and corresponding test or external evidence are available. A workflow being in progress is not a pass. Documentation of a control is not implementation of that control. No merge, production deployment, customer onboarding, or destructive legacy-source removal is authorized by this ledger.

At review time, PR #61 is open, Draft, and not merged. The Rust-native portal has server-rendered pages and a same-origin BFF, but its home and section routes are directly registered without session-validation middleware. Those routes must not be treated as authenticated or production-ready. The BFF forwards authentication/session/CSRF headers to the API; the API remains the authority for identity and authorization. The current Rust portal is a shell, not a complete set of authenticated business workflows.

## Verified evidence at reviewed head

- Full-history secret scan: completed successfully.
- PostgreSQL migration and tenant RLS integration workflow: completed successfully.
- Repository quality documentation/defensive checks: completed successfully.
- Existing portal frontend build validation: completed successfully (this still uses Node/Vite as a transitional compatibility check).
- Rust workspace formatting and Clippy steps completed in active CI runs; Rust tests were still running at review time.
- Rust dependency audit was still running at review time.
- Release-candidate workflow had not yet exposed jobs at review time.
- Do not extrapolate any of these results to a later commit without checking that commit's exact workflow runs.

## 100 stages

Status vocabulary: VERIFIED = evidence observed; PARTIAL = foundation exists but acceptance incomplete; BLOCKED = prerequisite or implementation gap; PLANNED = not yet evidenced.

### A. Identity, sessions, and browser protection (1–15)
1. PARTIAL — Keep Entra OIDC authorization-code flow with PKCE and exact redirect URI allowlist.
2. PARTIAL — Verify issuer, audience, tenant, signature, key rotation, nonce, and state in the API.
3. PARTIAL — Keep OIDC state and nonce short-lived, browser-bound, and single-use.
4. PARTIAL — Store only opaque session-token digests in PostgreSQL.
5. PARTIAL — Bound session lifetime and reject expired, revoked, deleted-user, and inactive-user sessions.
6. PARTIAL — Use host-only Secure HttpOnly session cookies with explicit SameSite policy.
7. PARTIAL — Bind CSRF tokens to the server-side session and reject duplicate/malformed headers.
8. BLOCKED — Add portal-side session validation middleware for every protected HTML route.
9. BLOCKED — Redirect unauthenticated browser navigation to Entra start without leaking callback parameters.
10. BLOCKED — Add explicit authenticated logout flow and reliable cookie/session revocation.
11. PLANNED — Add idle timeout and absolute timeout behavior with clear user experience.
12. PLANNED — Add session rotation after authentication and privilege changes.
13. PLANNED — Add concurrent-session policy and administrative revocation.
14. PLANNED — Add browser end-to-end tests for login, callback, expiry, logout, and replay rejection.
15. PLANNED — Verify MFA and account-recovery policy in a non-production Entra tenant.

### B. BFF, HTTP, and application boundary (16–30)
16. PARTIAL — Restrict BFF destinations to the configured API origin.
17. PARTIAL — Restrict forwarded HTTP methods and route prefixes.
18. PARTIAL — Disable upstream redirects and preserve multiple Set-Cookie headers separately.
19. PARTIAL — Enforce request and response size limits and upstream timeouts.
20. PARTIAL — Use request-header allowlisting and avoid forwarding Host or arbitrary forwarding headers.
21. PARTIAL — Added BFF rejection for encoded slash/backslash/NUL/percent, raw backslash/NUL, and double-encoding path ambiguities, with unit tests; CI for the new commit is not yet available.
22. PLANNED — Verify URL normalization cannot escape the allowed API path namespace.
23. PLANNED — Add per-route content-type and body-schema validation at the API boundary.
24. PLANNED — Add request correlation IDs with strict validation and safe propagation.
25. PLANNED — Add structured redaction for authorization, cookies, tokens, OIDC codes, and personal data.
26. PLANNED — Add configurable per-user and per-IP rate limits with trusted-proxy rules.
27. PLANNED — Add bounded concurrency and backpressure for upstream calls.
28. PLANNED — Add safe error mapping that never returns upstream internals.
29. PLANNED — Add timeout, cancellation, and disconnect propagation tests.
30. PLANNED — Add fuzz/property tests for BFF target parsing and security-sensitive headers.

### C. Tenant isolation and authorization (31–40)
31. VERIFIED — Existing PostgreSQL tenant RLS integration workflow passed at reviewed head.
32. PARTIAL — Keep tenant identity derived from authenticated server-side principal, never request-supplied tenant IDs.
33. PLANNED — Build a route-by-route role and tenant authorization matrix.
34. PLANNED — Add cross-tenant read denial tests for every tenant-owned resource.
35. PLANNED — Add cross-tenant write, update, delete, and bulk-operation denial tests.
36. PLANNED — Test nested-resource and relationship authorization to prevent IDOR.
37. PLANNED — Verify background jobs preserve tenant context and cannot cross tenant boundaries.
38. PLANNED — Verify exports, reports, search, and aggregate endpoints enforce tenant scope.
39. PLANNED — Test tenant isolation using the least-privileged production runtime database role.
40. PLANNED — Obtain independent review of tenant boundary and authorization design.

### D. PostgreSQL and data lifecycle (41–50)
41. VERIFIED — Migration/RLS integration passed in the reviewed CI workflow.
42. PARTIAL — Preserve separate migration identity and runtime identity.
43. PLANNED — Prove runtime role is not table owner and lacks BYPASSRLS.
44. PLANNED — Verify all SECURITY DEFINER functions pin a safe search_path and have narrow EXECUTE grants.
45. PLANNED — Add migration rollback/forward-recovery procedures and compatibility tests.
46. PLANNED — Add indexes and query-plan checks for tenant-scoped high-volume tables.
47. PLANNED — Add transaction boundaries and concurrency tests for critical workflows.
48. PLANNED — Define retention, archival, and deletion policy for tenant records.
49. PLANNED — Add backup encryption, point-in-time recovery, and restore drills.
50. PLANNED — Add data integrity checks and audit trails for privileged mutations.

### E. Authenticated enterprise portal workflows (51–60)
51. PARTIAL — Rust server-rendered Persian RTL portal shell exists.
52. BLOCKED — Protect overview and all section routes with verified server-side sessions.
53. PLANNED — Add authenticated organization profile and member management.
54. PLANNED — Add engagement and assessment lifecycle screens.
55. PLANNED — Add findings, severity, ownership, remediation, and status workflows.
56. PLANNED — Add controls, evidence metadata, and control-to-finding relationships.
57. PLANNED — Add assignments, comments, approvals, and activity history.
58. PLANNED — Add tenant-aware dashboard queries and safe pagination/filtering.
59. PLANNED — Add accessible keyboard navigation, RTL review, and responsive behavior.
60. PLANNED — Complete workflow parity and acceptance tests against approved product requirements.

### F. Evidence, reports, and publication (61–68)
61. PARTIAL — Evidence metadata registration exists; it is not equivalent to secure file upload.
62. BLOCKED — Implement private object storage with tenant-scoped upload/download authorization.
63. PLANNED — Add quarantine and malware scanning before evidence becomes accessible.
64. PLANNED — Add file type, size, checksum, and content validation.
65. PLANNED — Add retention, legal hold, deletion, and access audit for evidence.
66. PARTIAL — On-demand PDF export exists; immutable report archive is not complete.
67. PLANNED — Validate Persian glyph coverage, shaping, pagination, and RTL rendering with representative documents.
68. BLOCKED — Keep report publication disabled until immutable snapshots, private archive, integrity verification, and approval separation are tested.

### G. Supply chain, containers, and release engineering (69–78)
69. PARTIAL — Rust dependency audit workflow is configured; reviewed run was still in progress.
70. PARTIAL — Existing Node/Vite portal dependency audit is a transitional check, not evidence of full JS removal.
71. PLANNED — Pin toolchains and action versions and document update policy.
72. PLANNED — Generate SBOM for each release candidate and verify dependency provenance.
73. PLANNED — Build reproducible release artifacts and record cryptographic checksums.
74. PLANNED — Build minimal non-root API and portal containers.
75. PLANNED — Verify read-only filesystem, dropped capabilities, resource limits, and restricted network egress.
76. PLANNED — Scan container images and base-image vulnerabilities.
77. PLANNED — Add hardened runtime smoke tests using synthetic data.
78. PLANNED — Verify rollback to the last approved artifact digest.

### H. Observability and operations (79–85)
79. PLANNED — Add health/readiness semantics that distinguish process liveness from dependency readiness.
80. PLANNED — Add metrics for request latency, errors, saturation, and auth outcomes without sensitive labels.
81. PLANNED — Add structured security audit events with tamper-resistant retention.
82. PLANNED — Add alert thresholds and on-call escalation runbooks.
83. PLANNED — Add incident response playbook and credential rotation procedure.
84. PLANNED — Run disaster-recovery and backup restoration exercises.
85. PLANNED — Verify graceful shutdown, connection draining, and deployment interruption behavior.

### I. Legacy retirement and migration parity (86–92)
86. PARTIAL — TypeScript backend source and its npm manifest were removed in the migration branch according to the PR summary.
87. BLOCKED — JavaScript/Vite frontend and its Node build remain present as transitional compatibility code.
88. PLANNED — Inventory every remaining JS/TS file, package, lockfile, workflow, script, and deployment reference.
89. PLANNED — Map every legacy user-visible workflow to a Rust implementation and automated acceptance test.
90. PLANNED — Compare API contracts, error semantics, authorization, and pagination for parity.
91. PLANNED — Remove legacy browser assets only after staging parity acceptance and rollback plan.
92. PLANNED — Prove clean checkout builds and deploys without Node/npm/Vite after approved retirement.

### J. Staging, independent review, and release decision (93–100)
93. PLANNED — Configure isolated staging with synthetic data and no production credentials.
94. PLANNED — Validate Entra login, tenant isolation, portal workflows, and audit trails end to end.
95. PLANNED — Run dependency, secret, container, static, dynamic, and penetration testing.
96. PLANNED — Complete accessibility, RTL, performance, and resilience acceptance.
97. PLANNED — Complete legal/privacy review, customer authorization terms, and retention policy.
98. PLANNED — Obtain independent security review and remediate all critical/high findings.
99. PLANNED — Freeze exact artifact digests, approve rollback, and obtain explicit release authorization.
100. PLANNED — Promote only the exact tested artifact to production after written approval.

## Latest code change (2026-12-31)\n\nCommit `1df9b6af8e290e1a68c1958337e6e878c050c0d4` adds a fail-closed BFF path precheck. It rejects encoded slash (`%2f`), backslash (`%5c`), NUL (`%00`), encoded percent (`%25`, preventing a second decoding layer), and raw backslash/NUL in the path component while leaving query-string values untouched. Unit tests cover case variants, double encoding, raw backslash, and an encoded query value. The commit is present on the PR branch; automated CI results for this exact SHA were not yet visible at the time of this update.\n\n## Immediate next execution sequence

1. Implement portal-side session validation using the shared PostgreSQL session lifecycle, with a narrow public-route allowlist for health and static assets only.
2. Add route tests proving unauthenticated requests cannot receive portal HTML and authenticated requests cannot access another tenant's data.
3. Ensure login callback and logout behavior do not create redirect loops; preserve OIDC callback and CSRF protections.
4. Add BFF URL normalization tests for encoded path separators and ambiguous encodings.
5. Re-run formatting, Clippy, workspace tests, PostgreSQL/RLS, dependency audit, secret scan, and release-candidate jobs on the resulting exact commit.
6. Keep PR #61 Draft until all required parity and security gates are satisfied.

## Release decision

NOT APPROVED FOR PRODUCTION. PR #61 remains Draft and unmerged. No production credentials, cloud resources, customer data, or external deployment are to be created by this plan.
