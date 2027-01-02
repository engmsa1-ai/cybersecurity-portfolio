# Rust portal migration: parity and release gates

**Status:** migration in progress; this document is an evidence-based gate, not a completion claim.

## Verified branch state

- The Rust workspace and server-rendered portal are present on the migration branch.
- The legacy browser portal still exists under `portal/`: `package.json`, `package-lock.json`, `vite.config.js`, `src/main.js`, and `public/config.js`.
- The legacy portal imports `oidc-client-ts` and uses Vite. Therefore JavaScript/Node/Vite removal is not complete.
- The Rust portal uses server-side Entra session/BFF flows; this is the intended replacement direction.

## Parity areas present in the Rust portal

The current Rust portal contains server-rendered areas and BFF paths for engagements, findings, control assessments, evidence metadata, reports, tenant members, audit events, and remediation actions. Role checks and form parsing are implemented in Rust, with tests covering malformed/duplicate fields, HTML escaping, access boundaries, and remediation read/write role separation.

## Remaining gates before deleting the legacy portal

1. **Authentication parity:** validate Entra sign-in, callback, refresh/session expiry, logout, CSRF, cookie rotation, and error paths end-to-end against a test tenant.
2. **Engagement and findings:** verify every legacy create/list/update action has a Rust route, equivalent validation, tenant/engagement scoping, and role tests.
3. **Control assessments:** verify create/update/review workflows, reviewer assignment, and the full role matrix with cross-tenant and inactive-membership cases.
4. **Remediation ownership:** replace manual owner UUID entry with a least-privilege, tenant-scoped active-member selector. Do not reuse the tenant-administrator-only member directory for assessors.
5. **Evidence:** metadata listing is not evidence upload parity. Upload requires authenticated scoped intake, content/size validation, quarantine, malware scanning, private object storage, and safe download authorization.
6. **Reports:** the legacy portal exposes preview and PDF-download actions. The Rust portal renders report rows with preview and PDF-download links through the authenticated `/api/v1/*` BFF proxy. The current PDF renderer intentionally returns `503 Service Unavailable` when any rendered field contains non-ASCII text because its built-in font cannot render Persian safely; the UI now discloses this Latin-text-only limitation. Add Unicode font support and tests before claiming Persian report-export parity. The BFF now accepts a PDF response only on the exact tenant/report UUID route, requires `application/pdf` and the exact report-derived attachment filename, preserves `Content-Disposition`, adds `no-store, private` and `nosniff`, and applies the existing 4 MiB response cap. Unit contract tests cover malformed routes, media-type mismatch, and unsafe filenames. Verify the full authenticated upstream exchange, tenant isolation, and body-size behavior in integration tests. Keep publication disabled until immutable archive controls exist.
7. **Audit and members:** validate pagination, filtering, status transitions, role changes, audit completeness, and non-disclosure of cross-tenant records.
8. **Accessibility and UX:** keyboard navigation, RTL rendering, error recovery, responsive layouts, and all forms must be checked in browser-based smoke tests.
9. **Operations:** verify migrations, backup/restore, readiness/liveness, secret handling, container non-root execution, dependency audit, and release bundle provenance.

## Deletion criteria

Do not delete the five legacy portal files until the above parity gates are evidenced by automated tests or documented manual test results. Then update CI, container builds, deployment manifests, and documentation in the same migration sequence. The final repository scan must show no runtime dependency on Node.js, npm, JavaScript, TypeScript, or Vite.

## Release safety

The migration pull request must remain draft/open until parity and release checks pass and a human explicitly approves the merge. No production deployment is authorized by this document.
