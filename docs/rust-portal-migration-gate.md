# Rust Portal Migration Gate

**Status:** Open engineering gate — not approved for merge or production.
**Repository:** `engmsa1-ai/cybersecurity-portfolio`
**Tracked PR:** #61
**Reviewed head:** `e0c1073feb487fbd445a2212d6367b39e5168d15`

This document records verified migration blockers so that legacy assets are removed only after their behavior has a tested Rust replacement. A successful Rust build alone is not evidence of feature parity.

## Verified architecture

- The Cargo workspace contains `backend-rust` and `portal-rust`.
- The Rust portal uses server-rendered HTML and a same-origin BFF. Its security middleware sets restrictive response headers and delegates session identity and tenant authorization to the API.
- The legacy portal remains a separate Vite application using `oidc-client-ts` and browser-side access-token handling. It is still built by a transitional CI validation job.
- The Rust portal contains views for overview, engagements, findings, controls, evidence, reports, assignments, and members.

## Legacy removal inventory

These five files remain and are a hard stop for claiming a Rust-only portal:

| Path | Why it remains a blocker |
|---|---|
| `portal/package.json` | Retains the legacy Node/npm application manifest. |
| `portal/package-lock.json` | Retains the legacy npm dependency graph. |
| `portal/vite.config.js` | Retains the Vite build configuration. |
| `portal/src/main.js` | Retains browser-side portal workflows and OIDC client behavior. |
| `portal/public/config.js` | Retains the legacy browser configuration contract. |

Do not delete these files until the Rust portal is the validated replacement and all build, container, deployment, documentation, and CI references have been migrated.

## Feature-parity and release blockers

1. **Identity and Entra ID:** verify real Entra tenant/client configuration, callback/logout behavior, PKCE/state/nonce validation, session rotation/revocation, CSRF, cookie attributes, MFA policy, and error handling in an integration environment. Placeholder configuration is not production-ready.
2. **Portal workflow parity:** compare every legacy screen, form, action, role guard, empty/error state, and API request against the Rust portal. Specifically verify engagement creation/selection, findings, controls and reviewer assignment, evidence metadata, remediation, reports and report lifecycle, audit, member administration, and assignments.
3. **Evidence lifecycle:** metadata views do not establish secure file upload/download. Release requires private object storage, tenant-scoped authorization, content-type and size validation, malware scanning/quarantine, retention/deletion controls, and audit coverage.
4. **PDF internationalization:** the current PDF implementation has a documented non-ASCII limitation. Persian/Arabic output requires licensed font embedding plus shaping and bidirectional layout; merely embedding a font is insufficient. Add generated-PDF integration tests with Persian and mixed-direction text before removing the limitation.
5. **Report integrity:** verify preview and PDF authorization, tenant and engagement isolation, response size limits, content type/disposition, PDF signature, cache controls, and audit events. Digital signing, immutable archive, and private artifact storage are not currently established.
6. **Database and tenant isolation:** run migrations against disposable PostgreSQL and test RLS and cross-tenant/cross-engagement denial for each data workflow.
7. **Supply chain and release packaging:** verify locked Rust dependencies, vulnerability/license policy, reproducible build inputs, non-root runtime, image/package contents, SBOM/provenance where configured, and secret scanning across reachable Git history.

## Exit criteria for deleting the legacy portal

- A route-by-route parity matrix is complete, with each legacy capability mapped to a Rust route/view and an automated test.
- Entra ID integration tests pass against a dedicated test tenant; no placeholder values are used.
- Rust portal end-to-end tests cover all supported roles and cross-tenant denial.
- Evidence and report workflows have documented, tested storage and retention guarantees; unsupported features are clearly disabled rather than represented as complete.
- Persian PDF rendering is supported and regression-tested, or the PDF feature is explicitly excluded from the release scope.
- All runtime/build references to Node.js, npm, JavaScript, TypeScript, Vite, and `oidc-client-ts` are removed or explicitly justified as non-runtime tooling.
- CI is updated to validate the Rust portal only; container and deployment manifests no longer package or invoke the legacy portal.
- A repository-wide search and clean release build confirm that the five legacy files and their dependencies are no longer required.

## Current decision

**Keep the five legacy files for now.** The available evidence establishes that the Rust portal is substantial, but does not establish complete feature parity or production identity/storage readiness. This is a deliberate safety gate, not a claim that migration is finished.

PR #61 must remain Draft/Open until its validation gates pass. No merge or production deployment is authorized by this document.

## Verified CI evidence — 2027-01-02

Reviewed against PR #61 head `e0c1073feb487fbd445a2212d6367b39e5168d15`.

Successful GitHub Actions runs on this exact head:

- Rust workspace quality and security — run `53243028496`: formatting, Clippy with warnings denied, Rust unit/binary tests, non-database membership HTTP integration tests, workspace build, and Rust dependency advisory audit all succeeded.
- PostgreSQL migration validation — run `53243028546`: ordered migrations, runtime privilege checks, RLS, audit atomicity/append-only behavior, OIDC transaction functions, portal session lifecycle, tenant membership lifecycle, concurrent administrator demotion, and reviewer-assignment revocation race tests succeeded.
- Repository quality — run `53243028555`: PostgreSQL migration/RLS, documentation and defensive artifact validation, Rust migration invariants, backend authorization invariants, portal security invariants, and transitional legacy portal build succeeded.
- Dependency and supply-chain checks — run `53243028495`: Rust dependency advisory audit succeeded.
- Full Git history secret scan — run `53243028559`: succeeded.

The release-candidate run `53243028531` completed successfully on this exact head. Its Rust-only release-path check, legacy inventory check, production preflight validator, formatting, static analysis, Rust unit/binary tests, non-database HTTP integration tests, workspace build, hardened container builds, non-root runtime verification, container smoke test, and release-bundle assembly/upload all passed. The release-candidate workflow is therefore green; this does not waive the independent Entra staging, portal feature-parity, evidence-storage, PDF internationalization, and production security gates below.

The committed workspace `Cargo.lock` is present and is used by the locked Rust validation path; lockfile creation is no longer an outstanding blocker. The repository inventory at this head contains no `.ts` or `.tsx` files. The five transitional legacy portal files remain: `portal/package.json`, `portal/package-lock.json`, `portal/vite.config.js`, `portal/src/main.js`, and `portal/public/config.js`. The three JavaScript files and two npm manifests remain intentional blockers until the Rust portal has accepted feature parity. The Vercel status checks reported `build-rate-limit`; they are not successful deployment evidence.

These CI results validate substantial Rust backend, database, security, and packaging preparation. They do not establish Entra staging integration, full browser workflow parity, secure evidence file storage/scanning, Persian/Arabic PDF rendering, or production readiness. PR #61 remains Draft/Open and unmerged; no production deployment is authorized.
