# Rust Portal Migration Gate

**Status:** Open engineering gate — not approved for merge or production.
**Repository:** `engmsa1-ai/cybersecurity-portfolio`
**Tracked PR:** #61
**Reviewed head:** `de61f6ce19643fb071f2c425346b5d4278973b88`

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
## Branch reinspection — 2027-01-02

The migration branch was re-read after the earlier CI snapshot. This is a source-inventory and parity-documentation reinspection, not a claim that the later branch head has passed CI.

### Confirmed Rust replacement surface

- `portal-rust` is a Cargo workspace member and uses Axum server-rendered pages, a same-origin BFF, and shared session/token modules.
- The Rust portal defines the overview, engagements, findings, controls, evidence, reports, assignments, and members sections.
- The BFF validates bounded upstream JSON contracts and proxies same-origin authenticated requests. The portal applies restrictive response headers and delegates identity/session checks to the API.
- The repository's Rust feature-parity matrix continues to classify the major workflows as partial or implemented-but-awaiting-acceptance. Evidence binary transfer, invitations, complete report publication/archive, and Persian/Arabic PDF output remain unaccepted or blocked.

### Confirmed legacy portal surface

The following five files still exist on the migration branch and must not be deleted yet:

- `portal/package.json`
- `portal/package-lock.json`
- `portal/vite.config.js`
- `portal/src/main.js`
- `portal/public/config.js`

The legacy `portal/README.md` still documents a Node.js/npm build and browser OIDC configuration, while `portal/index.html` and `portal/src/style.css` remain part of the old static/Vite interface. Their continued presence is consistent with the Draft PR's explicit transitional scope; it is not evidence of a Rust-only repository.

### Next acceptance work

1. Add a browser E2E suite for the Rust portal against a disposable API and PostgreSQL environment; cover login/session, tenant selection, every listed section, forms, role boundaries, CSRF/Origin failures, empty/error states, and keyboard/RTL behavior.
2. Complete real Entra test-tenant verification before accepting OIDC integration.
3. Implement private evidence object storage and malware quarantine before enabling file transfer.
4. Complete immutable report artifact storage and Persian/Arabic shaping/bidi PDF tests, or explicitly exclude those capabilities from the release.
5. Remove the legacy portal build from transitional CI only after the browser acceptance suite and capability matrix pass. Then remove the five legacy files and verify repository-wide runtime/build references.
6. Run the full CI and release-candidate workflows on the exact resulting PR head. Do not reuse the earlier `e0c1073` run results as proof for a later commit.

**Decision unchanged:** keep PR #61 Draft/Open; do not merge or deploy. This reinspection does not authorize destructive legacy removal.

## Follow-up verification — 2027-01-02

Reviewed against PR #61 head `666686f0f095c313eb9e6461f5e1aa2542c65f88`.

- Tightened the shared Rust evidence filename contract to reject the special dot-only names `.` and `..`, in addition to path separators, control characters, empty names, and overlong names.
- Added unit-test cases for both dot-only names. The source update is committed as `666686f0f095c313eb9e6461f5e1aa2542c65f88`.
- Re-fetched the committed source and confirmed the validator and both regression cases are present.
- The GitHub Actions workflow-run query for this exact commit returned no runs, and its combined commit-status query returned no statuses. Therefore no build, lint, test, audit, or release result is claimed for this head.
- PR #61 remains Draft/Open and unmerged. GitHub currently reports `mergeable=false`; the reason has not yet been established.

This is a narrow input-validation hardening change only. It does not enable evidence upload, storage, download, malware scanning, or production use. Those capabilities remain gated on a real private-storage and scanner integration with tenant-isolation and lifecycle tests.

## Filename portability hardening — 2027-01-02

The shared Rust evidence metadata contract was tightened further:

- Reject filesystem- and header-ambiguous characters `<`, `>`, `:`, `"`, `|`, `?`, and `*` (the colon rule is represented without the display-space in source).
- Reject names ending in a dot or a space, in addition to the existing empty, dot-only, path-separator, control-character, and length checks.
- Add regression cases for alternate-stream syntax, wildcard characters, pipe, trailing dot, and trailing space.

This is a filename metadata validation improvement only. It is not content-type sniffing, malware scanning, safe file transfer, or a storage integration. CI and Rust test execution must still be confirmed on the resulting commit.

## Backend evidence-boundary regression coverage — 2027-01-02

Reviewed the backend evidence route at commit `65a3f56f3fe5ae2447660f74d7c8ab2c8f5d32d9`.

- Added route-level unit coverage proving the backend rejects filename metadata containing alternate-stream syntax, quotes, pipes, wildcard characters, angle brackets, and a trailing dot.
- Added route-level unit coverage proving MIME values with parameters and unlisted binary/executable media types are rejected by the backend boundary.
- These tests exercise `valid_create`, the validation function used before the evidence metadata insert; they complement the shared portal filename-contract tests.
- No storage or file bytes are accepted by this route. It remains metadata-only and reports `storage_not_configured`.

The changes have been committed and source-retrieved, but no Rust test, Clippy, build, or CI success is claimed until a fresh run reports results for the exact PR head. The evidence storage/scanning integration, browser parity, Entra staging, and internationalized PDF gates remain open. PR #61 remains Draft/Open; do not merge or deploy.

## Evidence response contract regression — 2027-01-02

At backend commit `24132ef88a893938d939a03e1339af5693999486`, added a serialization regression test for the evidence-create response. It asserts that the API reports `available: false` and `storage_not_configured`, and that neither the response nor its metadata item exposes upload/download URLs, storage object keys, or file bytes. It also checks that the response note explicitly describes the metadata-only state.

This test protects the current fail-closed contract; it does not implement storage or prove end-to-end upload safety. A real private storage adapter, short-lived authorized transfer flow, quarantine, malware scanning, and lifecycle tests remain required before enabling evidence transfer.

## Same-tenant engagement evidence isolation regression — 2027-01-02

At database test commit `6fe2a1b97f99d4e401ab27aee12f15e73276389b`, extended `database/tests/rls_smoke_test.sql` with a second synthetic evidence record in a same-tenant engagement that is not assigned to the assessor.

- Tenant administrator assertion now expects evidence metadata from both tenant-A engagements.
- The assessor assertion continues to expect exactly one record, and its failure message explicitly identifies same-tenant unassigned evidence as the forbidden leak.
- This distinguishes tenant isolation from engagement-assignment isolation for evidence rows.

This is a test-suite change only. It has not been executed against PostgreSQL in this turn; no RLS test pass is claimed. The migration files remain marked draft pending independent PostgreSQL/security review and disposable-database integration validation.

## Assessor evidence-write denial regression — 2027-01-02

At database test commit `99fe3201dc0a55e80d22003cb6273c0b0a3c60db`, extended the assessor RLS smoke-test transaction with a negative write case:

- The assessor attempts to insert evidence metadata into a same-tenant engagement that is not assigned to that assessor.
- The test expects PostgreSQL to reject the insert with `insufficient_privilege`, matching the row-level security `WITH CHECK` denial path.
- This complements the existing visibility assertion and unassigned-finding write denial, so the evidence table now has explicit same-tenant read-isolation and write-isolation regression coverage.

The test source has been committed and retrieved, but has **not** been executed against PostgreSQL in this turn. No RLS pass is claimed. The test uses the existing disposable-database smoke-test fixture; CI must execute it on the exact PR head before this gate can be accepted.

## Scanner queue fixture consistency — 2027-01-02

A follow-up review of the same-tenant evidence fixture found that the dedicated scanner smoke test still expected one clean evidence row even though the fixture now seeds two tenant-A evidence rows (one in the assessor's assigned engagement and one in an unassigned engagement). The scanner policy is intentionally tenant-queue scoped, so the scanner update covers both tenant-A rows.

At commit `de61f6ce19643fb071f2c425346b5d4278973b88`, corrected the scanner assertion to expect both tenant-queue records to transition to the clean/available state. This prevents the new isolation fixture from creating a false-negative scanner lifecycle test.

The SQL test has been source-reviewed only; it has not been executed against PostgreSQL in this turn. The scanner role's production grant graph and deployment configuration still require independent review. No CI or runtime pass is claimed.

## Runtime/scanner role separation regression — 2027-01-02

At commit `c7fc745d22b82603ee34b35da2139f054e0adafb`, extended the PostgreSQL RLS smoke test with database-role boundary assertions:

- Require both `app_runtime` and `evidence_scanner` to exist.
- Assert neither role is a PostgreSQL superuser nor has `BYPASSRLS`.
- Assert `app_runtime` is not a member of `evidence_scanner`, preventing the application runtime role from inheriting or assuming scanner privileges through role membership.

This is a source-level regression gate, not proof of production grants or deployment configuration. The smoke test has not been executed against PostgreSQL in this turn; CI and a deployment-role audit remain required.

## Evidence scanner least-privilege and invalid-state regression — 2027-01-02

At commit `6d0d387555056bcbe64f68a08d05588bf64b003b`, extended the PostgreSQL RLS smoke test to assert that:

- `evidence_scanner` cannot update tenant, engagement, storage-key, or evidence-type metadata columns.
- `evidence_scanner` cannot insert or delete evidence records.
- A scanner update attempting to mark evidence both `available` and `malicious` is rejected by the evidence lifecycle CHECK constraints.
- The existing clean-scan transition remains the positive-path fixture.

These are regression assertions against the declared migration grants and constraints. They are not a substitute for executing the SQL against the target PostgreSQL version. No database execution or CI result is claimed for this commit.

## Cross-tenant scanner queue isolation regression — 2027-01-02

At commit `c0d0c95782d923de17387b72b811c3a3a3266aed`, expanded the disposable PostgreSQL RLS fixture with one synthetic Tenant B evidence row and added scanner assertions:

- Under Tenant A context, the scanner sees exactly Tenant A's two queue records.
- Tenant A scanner context cannot see or update Tenant B's evidence.
- Under Tenant B context, the scanner sees exactly Tenant B's one queue record.
- The test restores Tenant A context before exercising the existing clean/malicious lifecycle checks.

The same edit normalized five malformed single-dollar PL/pgSQL block delimiters in the smoke-test file to standard dollar-quoted delimiters. Static source inspection confirms the scanner isolation assertions and delimiter consistency; the SQL has not been executed against PostgreSQL in this turn.

### Scanner smoke-test delimiter correction

A follow-up source inspection found three scanner-specific PL/pgSQL blocks still had incomplete dollar delimiters after the previous edit. Commit `46ca53c6b5c6e00da8eed6b137067b5f61b3e396` changes those blocks to the explicit `$rls$` delimiter and matching terminators. Static inspection is required again before considering this SQL ready to execute.

The final scanner test delimiter pass at `54764d7e5b113211411fe7d16be11e495cbecd76` also aligns the third scanner PL/pgSQL block's closing `$rls$` tag. The opener/closer count is checked against the exact branch file before any execution claim.

## Evidence lifecycle state machine and scanner least privilege — 2027-01-02

Added migration `018_evidence_lifecycle_state_machine.sql` and extended the disposable PostgreSQL RLS smoke test.

The migration:
- Revokes the scanner's direct UPDATE privilege on `updated_at`; the database trigger maintains that timestamp.
- Restricts lifecycle mutations to `evidence_scanner`.
- Enforces explicit upload transitions: pending → uploaded → quarantined → available, with rejection paths and quarantine/rejection/expiry handling from available.
- Makes rejected and expired references terminal; a replacement must use a new evidence reference.
- Enforces scan-state transitions and keeps malicious evidence quarantined or rejected.
- Requires completed upload metadata before availability.

The smoke test now:
- Asserts the scanner has no UPDATE privilege on `updated_at`.
- Exercises the staged upload/quarantine/clean-availability path.
- Rejects a malicious-to-available transition.
- Rejects reactivation of a rejected evidence reference.
- Checks server-maintained upload/update timestamps.

Static source review confirms the migration and test assertions are present. PostgreSQL execution, concurrent-session race testing, and CI on the resulting head remain outstanding; this is not a production approval.

### Final SQL delimiter audit correction

Static delimiter pairing found one remaining malformed `END $` terminator in the final lifecycle timestamp assertion. Commit `009b065d69eddd8da55e5b5605f9b2e70e506ff7` repairs it to `END $$;`. The exact branch file is rechecked for balanced standard and named PL/pgSQL blocks. This correction is source-level only until the PostgreSQL smoke test executes.

## Atomic evidence scan leases and worker fencing — 2027-01-02

Added migration `019_evidence_scan_leases.sql` and expanded the PostgreSQL RLS smoke test.

The migration introduces:
- Per-evidence scan claim tokens, claim timestamps, bounded lease expiry, and attempt counters.
- A tenant-scoped `claim_evidence_scan_batch` function using `FOR UPDATE SKIP LOCKED`, so concurrent workers cannot claim the same currently eligible row.
- A 1–100 item batch limit and a 30–3600 second lease bound.
- Expired-lease reclaim with a new random fencing token; workers must finalize with the exact token returned by the claim.
- Scanner-only execution privilege; the application runtime is denied access.
- Trigger enforcement that prevents direct scan verdict writes or attempt-counter edits without first acquiring a lease, requires claims to be for quarantined evidence, and disallows stealing an unexpired claim.
- Re-scan eligibility for clean evidence only after it has been moved back to quarantine.

The smoke test now checks:
- Scanner-only claim-function access and least-privilege lease-column grants.
- Rejection of direct clean verdicts and attempt-counter edits without a claim.
- Invalid batch and lease arguments.
- First worker claims both eligible tenant records and a second immediate claim receives zero.
- Persisted lease token, expiry, and attempt counter.
- A stale token cannot finalize a record.
- Malicious evidence cannot be made available.
- Successful scan finalization clears lease metadata before availability.

Static source review and SQL delimiter checks are not a substitute for running PostgreSQL. The actual CI migration/RLS integration result and a true two-session contention/expired-lease recovery test remain required before this gate can be marked passed. No scanner service or object-storage integration is claimed as deployed.

### Scanner claim privilege test delimiter audit

The scanner-only claim-function privilege assertion had a malformed opening dollar tag in the smoke test. It is corrected to the matching named `$rls$` delimiter in commit `c57f4e6a819477234cafd0f990b1ec435cbcec89`. Re-run the PostgreSQL migration validation against the latest branch head before accepting this gate.

### Terminal-state regression precision

The rejected-evidence regression now explicitly clears the active scan lease before attempting reactivation. This ensures the expected failure exercises the terminal `rejected` state guard, rather than failing earlier because lease metadata was still present.

## Rust evidence scanner database boundary — 2027-01-02

Added `backend-rust/src/evidence_scan.rs` and exported it from the Rust API crate.

The repository boundary:
- Requires the dedicated database login to report `current_user = evidence_scanner`; it refuses to use the ordinary API database role.
- Installs the tenant ID with transaction-local `set_config`, preventing tenant context from leaking through the connection pool.
- Calls the bounded SQL `claim_evidence_scan_batch` function and returns only the lease identity, fencing token, timestamps, and attempt count.
- Finalizes only when evidence ID, tenant ID, active scan state, exact fencing token, and unexpired lease all match.
- Maps a clean verdict to `available`; malicious/error verdicts remain quarantined.
- Treats a stale or superseded claim as a zero-row result, not as a successful finalization.
- Exposes a closed verdict enum and unit tests for UUID shape, verdict mapping, and batch/lease bounds.

Important limitation: this is the Rust database boundary, not a malware engine, object-storage transport, worker process, or production scanner deployment. No file bytes are read or uploaded by this module. A dedicated scanner DSN and a vetted malware-scanning adapter remain prerequisites.

Static source inspection is not a Cargo build. Fresh Rust CI, PostgreSQL integration tests, and a two-worker contention/lease-expiry test remain outstanding.

### Scanner lease payload extension

The internal Rust lease projection now includes the private object-store key plus original filename, media type, and declared byte size. These fields are returned only by the scanner repository, not by the public evidence API. They provide the minimum metadata needed for the next private-storage adapter and bounded download validation.

The scanner worker must treat the object key as an opaque server-generated locator: it must never accept a client-supplied key, concatenate it into a filesystem path, log it, or expose it in telemetry. The object-storage adapter must enforce a byte limit independently of the declared metadata size and verify the actual content type/signature before scanning.

### Pre-retrieval evidence metadata validation

The Rust scanner boundary now exposes `validate_scan_object_metadata` for use before any object-store retrieval. It rejects:
- empty, oversized, absolute, backslash-containing, control-character, or traversal-style object keys;
- missing, zero, negative, or greater-than-100-MiB declared object sizes;
- overlong or control-character-containing filename and media-type metadata.

The 100-MiB limit is a conservative initial application ceiling and must be reconciled with the product's accepted evidence-size policy before deployment. It does not replace a streaming byte counter in the object-store adapter; actual downloaded bytes must be capped independently. Filename and media type remain descriptive metadata and must never be trusted as proof of file type.

Validation is a pre-fetch guard, not a verdict operation. Verdict finalization remains independently fenced by tenant, evidence ID, claim token, active state, and lease expiry so invalid descriptive metadata cannot prevent an error verdict from being recorded when appropriate.

Unit tests cover valid metadata, path traversal/absolute keys, missing/zero/oversized size, and control characters. These tests are authored but await a fresh Cargo CI result.

### Bounded evidence stream verification in Rust

The scanner boundary now includes a provider-neutral `verify_object_stream` primitive. It consumes an asynchronous reader with a fixed 64-KiB buffer, computes SHA-256 incrementally, and enforces the 100-MiB application ceiling against actual bytes read rather than trusting the database's declared size.

The function rejects:
- zero or over-limit declared sizes;
- streams that end before the declared size;
- streams that exceed the declared size or the global byte ceiling;
- malformed recorded SHA-256 values;
- digest mismatches against an optional recorded SHA-256 value.

It returns only the observed byte count and lowercase SHA-256 digest. It does not buffer the whole object in memory and does not implement a storage provider, authorization, malware detection, or file-signature inspection. The caller must still obtain the reader from a private tenant-authorized storage adapter, independently verify file signatures, and stream into a malware engine or isolated quarantine workflow. A storage adapter must also enforce network timeouts, response-size limits, and cancellation.

Four async unit tests cover the known SHA-256 of `abc`, short streams, digest mismatch/malformed digest, and actual bytes exceeding the declared size. These tests are committed but remain unverified until fresh CI runs on the exact PR head.


### Evidence stream deadline enforcement

The Rust stream verifier now enforces both a 30-second idle-read deadline and a 10-minute total-read deadline in addition to the fixed 64-KiB buffer, actual-byte ceiling, declared-length check, and optional SHA-256 comparison. Deadline expiry returns a distinct timeout error and does not produce a clean verdict. The timeout values are currently conservative code defaults and must be reconciled with deployment network characteristics and the product's maximum evidence size before production. Regression tests inject short deadlines to verify both idle and total timeout behavior without waiting for production timeout values.

This remains a provider-neutral stream primitive. It does not create an object-storage client, establish tenant authorization at the storage provider, inspect file signatures, invoke a malware engine, or run a background worker. A production adapter must preserve cancellation, close the remote response on timeout, and finalize the fenced lease as an error or let it expire safely.
