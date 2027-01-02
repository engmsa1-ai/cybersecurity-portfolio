# Rust Portal Feature-Parity Matrix

**Status:** Engineering assessment only — not a release approval.
**PR:** #61
**Baseline inspected:** legacy `portal/src/main.js` and Rust `portal-rust/src/main.rs` / `portal-rust/README.md`.
**Rule:** A matching Rust function or unit test is not, by itself, proof of end-to-end feature parity. Every row remains gated on browser-level tests against the real API and supported roles.

## Screen and workflow comparison

| Legacy capability | Rust implementation evidence | Assessment | Remaining acceptance evidence |
|---|---|---|---|
| Login / OIDC profile / logout | BFF auth relay, API OIDC/session implementation, portal logout and session tests | Partial | Dedicated Entra test tenant; browser Authorization Code + PKCE round trip; callback, state/nonce, cookie rotation, logout and error-path E2E. |
| Overview and tenant selection | RTL root shell, identity summary and tenant-aware page handlers | Partial | Live overview metrics, tenant switching, empty/error/loading states and role-specific browser tests. |
| Engagement list / create / lifecycle | `tenant_engagements`, create/transition handlers and form tests | Partial | Full browser workflow against API, date and lifecycle edge cases, manager/assessor/client-viewer authorization matrix. |
| Findings list / create | `tenant_findings`, create handler, renderer and validation tests | Partial | Browser create/list/refresh, severity/impact validation, tenant and engagement isolation. |
| Controls list / assess / update / review | `tenant_controls`, assessment create/update/review handlers and renderer tests | Partial | Full reviewer/assessor browser journey, decision persistence, stale-version/conflict behavior and cross-tenant denial. |
| Evidence metadata | `tenant_evidence`, metadata create handler and validation/escaping tests | Partial; metadata only | Secure binary upload/download is not established. Require private object storage, tenant-scoped authorization, malware scanning/quarantine, retention/deletion, size/content validation and audit tests. |
| Remediation actions | List/create/update handlers, role gates and form tests | Partial | Browser workflow, ownership/assignment rules, status transitions, audit and tenant-isolation tests. |
| Reports list / preview | Tenant-scoped list and authenticated preview links | Partial; read-oriented | End-to-end create/submit/review/download/PDF workflows. Publication remains disabled until immutable snapshots and private archive storage exist. |
| PDF generation / download | Legacy `downloadReportPdf`; Rust documentation records non-ASCII PDF limitation | Not at parity | Secure artifact generation and storage; Persian/Arabic shaping, bidi and embedded-font regression tests; authorization and audit tests. |
| Audit events | `tenant_audit` and audit renderer | Partial | Browser filters/pagination, event coverage for every mutation and role/tenant isolation. |
| Tenant member directory / management | `tenant_members`, keyset cursor validation, role/status update handlers and admin-gated tests | Partial | Browser pagination/filter/update tests; invitation workflow remains outside current scope; verify concurrency and last-admin protection end-to-end. |
| Engagement assignments | `tenant_assignments`, create/revoke handlers and CSRF/Origin contract test | Partial | Full browser tests for grant/revoke, role restrictions, assignment visibility and race/revocation behavior. |

## Cross-cutting release gates

- [ ] Browser E2E suite exercises every supported screen and mutation against a disposable API/database environment.
- [ ] Role matrix covers tenant administrator, engagement manager, assessor, reviewer and client viewer; unauthorized and cross-tenant requests are denied.
- [ ] Entra ID integration is tested using a dedicated test tenant and non-placeholder configuration.
- [ ] Session rotation, CSRF, Origin, cookie attributes, logout, expiry and revocation are verified in a real browser.
- [ ] Evidence upload/download has private storage, malware quarantine, retention and audit guarantees; metadata-only behavior is clearly labeled.
- [ ] Report publication and PDF download have immutable storage, authorization, audit and Persian/Arabic rendering tests, or are explicitly excluded from release scope.
- [ ] Accessibility, keyboard navigation, RTL layout, empty/error/loading states and responsive behavior are checked.
- [ ] CI validates the Rust portal and its containers; legacy portal build references are removed only after the parity gate passes.
- [ ] The five legacy files are removed only after all required rows are accepted: `portal/package.json`, `portal/package-lock.json`, `portal/vite.config.js`, `portal/src/main.js`, `portal/public/config.js`.

## Decision

The Rust portal has meaningful implementations across most legacy capability areas, but the evidence currently supports **partial migration, not complete parity**. Keep the legacy files and keep PR #61 Draft/Open. Do not merge or deploy to production based on this matrix. The next implementation gate is a browser E2E harness against a disposable Rust API/PostgreSQL environment, followed by explicit acceptance of each row above.
