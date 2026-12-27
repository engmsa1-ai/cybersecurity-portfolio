#!/usr/bin/env python3
"""Dependency-free static checks for the backend scaffold; not a compiler or security test."""
from pathlib import Path
import json
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
errors: list[str] = []

def require(condition: bool, message: str) -> None:
    if not condition:
        errors.append(message)

package_path = ROOT / "backend/package.json"
tsconfig_path = ROOT / "backend/tsconfig.json"
require(package_path.is_file(), "backend/package.json is missing")
require(tsconfig_path.is_file(), "backend/tsconfig.json is missing")
require((ROOT / "backend/Dockerfile").is_file(), "backend/Dockerfile is missing")
require((ROOT / "backend/.dockerignore").is_file(), "backend/.dockerignore is missing")

if package_path.is_file():
    try:
        package = json.loads(package_path.read_text(encoding="utf-8"))
        require(package.get("type") == "module", "backend package must declare ESM")
        require("typecheck" in package.get("scripts", {}), "typecheck script is missing")
        require("fastify-plugin" in package.get("dependencies", {}), "fastify-plugin dependency is missing")
        require("@fastify/cors" in package.get("dependencies", {}), "CORS middleware dependency is missing")
        require("pdfkit" in package.get("dependencies", {}), "PDF report generation dependency is missing")
    except json.JSONDecodeError as exc:
        errors.append(f"backend/package.json is invalid JSON: {exc}")

if tsconfig_path.is_file():
    try:
        tsconfig = json.loads(tsconfig_path.read_text(encoding="utf-8"))
        require(tsconfig.get("compilerOptions", {}).get("strict") is True, "TypeScript strict mode must be enabled")
    except json.JSONDecodeError as exc:
        errors.append(f"backend/tsconfig.json is invalid JSON: {exc}")

required_files = [
    "backend/src/config.ts",
    "backend/src/db.ts",
    "backend/src/auth/oidc.ts",
    "backend/src/auth/auth-plugin.ts",
    "backend/src/routes/me.ts",
    "backend/src/routes/engagements.ts",
    "backend/src/routes/findings.ts",
    "backend/src/routes/remediation.ts",
    "backend/src/app.ts",
    "backend/src/server.ts",
]
for relative in required_files:
    require((ROOT / relative).is_file(), f"{relative} is missing")

auth_path = ROOT / "backend/src/auth/oidc.ts"
if auth_path.is_file():
    auth = auth_path.read_text(encoding="utf-8")
    for marker in ['issuer: config.OIDC_ISSUER.replace(/\\/$/, "")', 'audience: config.OIDC_AUDIENCE', 'algorithms: ["RS256"]', 'config.ENTRA_SPA_CLIENT_ID', 'config.OIDC_REQUIRED_SCOPE']:
        require(marker in auth, f"OIDC verification marker missing: {marker}")

routes_path = ROOT / "backend/src/routes/engagements.ts"
if routes_path.is_file():
    routes = routes_path.read_text(encoding="utf-8")
    for marker in ["set_config('app.user_id'", "set_config('app.tenant_id'", "tenant_administrator", "engagement_manager", "INSERT INTO audit_events"]:
        require(marker in routes, f"tenant API security marker missing: {marker}")

for relative, markers in {
    "backend/src/routes/findings.ts": ["INSERT INTO findings", "INSERT INTO audit_events", "tenant_administrator", "assessor"],
    "backend/src/routes/remediation.ts": ["INSERT INTO remediation_actions", "INSERT INTO audit_events", "tenant_administrator", "assessor"],
    "backend/src/routes/reports.ts": ["report.draft_created", "report.submitted", "report.approved", "REPORT_ARCHIVE_NOT_CONFIGURED", "generated_by <> $3", "pg_advisory_xact_lock", "assessment_reports", "/preview", "Cache-Control", "client_viewer", "/pdf", "report.pdf_generated", "application/pdf", "Content-Disposition", "PDF_FONT_PATH", "REPORT_ARCHIVE_NOT_CONFIGURED"],
    "backend/src/routes/members.ts": ["membership.updated", "LAST_ADMIN_PROTECTION", "pg_advisory_xact_lock", "tenant_administrator", "FOR UPDATE"],
    "backend/src/routes/audit.ts": ["audit_events", "tenant_administrator", "reviewer", "set_config"],
    "backend/src/routes/control-assessments.ts": ["control_assessment.created", "control_assessment.reviewed", "control-definitions", "assessor_user_id <> $5", "reviewer"],
    "backend/src/routes/evidence.ts": ["evidence.metadata_registered", "storage_not_configured", "quarantine/", "scan_status"],
}.items():
    path = ROOT / relative
    if path.is_file():
        content = path.read_text(encoding="utf-8")
        for marker in markers:
            require(marker in content, f"{relative} missing security/feature marker: {marker}")

app_path = ROOT / "backend/src/app.ts"
if app_path.is_file():
    app = app_path.read_text(encoding="utf-8")
    for marker in ["findingRoutes", "remediationRoutes", "reportRoutes", "memberRoutes", "auditRoutes", "controlAssessmentRoutes", "evidenceRoutes", "cors", "config.CORS_ORIGIN"]:
        require(marker in app, f"API route registration missing: {marker}")

migration_path = ROOT / "database/migrations/001_initial_schema.sql"
if migration_path.is_file():
    migration = migration_path.read_text(encoding="utf-8")
    require("CREATE POLICY membership_self_or_tenant" in migration, "membership bootstrap RLS policy missing")
    require("FORCE ROW LEVEL SECURITY" in migration, "FORCE ROW LEVEL SECURITY missing")
    require(not re.search(r"CHECK\s*\([^;]*\),\s*\n\s*\);", migration, re.IGNORECASE), "possible trailing comma before SQL table close")
    require("app.tenant_id" in migration and "app.user_id" in migration, "transaction-local RLS context settings missing")

for migration_name in ["003_report_artifact_integrity.sql", "004_evidence_scan_integrity.sql"]:
    migration_file = ROOT / "database/migrations" / migration_name
    require(migration_file.is_file(), f"{migration_name} is missing")

evidence_migration_path = ROOT / "database/migrations/004_evidence_scan_integrity.sql"
if evidence_migration_path.is_file():
    evidence_migration = evidence_migration_path.read_text(encoding="utf-8")
    require("evidence_scanner" in evidence_migration, "dedicated evidence scanner role missing")
    require("evidence_scanner_actor_guard" in evidence_migration, "scanner actor trigger missing")
    require("42501" in evidence_migration, "scanner actor privilege denial missing")

if (ROOT / "backend/Dockerfile").is_file():
    dockerfile = (ROOT / "backend/Dockerfile").read_text(encoding="utf-8")
    require("USER node" in dockerfile, "backend container must run as non-root")
    require("FROM node:22-alpine AS build" in dockerfile, "pinned Node 22 build image missing")
    require("HEALTHCHECK" in dockerfile, "backend container healthcheck missing")
    require("database/migrations/002_evidence_lifecycle.sql" in migration or (ROOT / "database/migrations/002_evidence_lifecycle.sql").is_file(), "evidence lifecycle migration missing")

rls_test_path = ROOT / "database/tests/rls_smoke_test.sql"
if rls_test_path.is_file():
    rls_test = rls_test_path.read_text(encoding="utf-8")
    require("tenant A should see only its evidence metadata" in rls_test, "evidence tenant-isolation assertion missing")
    require("cross-tenant evidence write unexpectedly succeeded" in rls_test, "cross-tenant evidence write test missing")
    require("report publication without immutable artifact unexpectedly succeeded" in rls_test, "report publication artifact-integrity test missing")
    require("unscanned evidence became available unexpectedly" in rls_test, "evidence clean-scan publication test missing")
    require("dedicated scanner role could not mark clean evidence available" in rls_test, "scanner-role success test missing")
    require("DO $" not in rls_test.replace("DO $", ""), "malformed PostgreSQL dollar-quote block in RLS test")

if errors:
    print("Backend scaffold static validation FAILED:")
    for error in errors:
        print(f"- {error}")
    sys.exit(1)

print("PASS: backend scaffold static invariants")
print("NOTE: This check does not compile TypeScript, parse SQL, connect to PostgreSQL, or test runtime security.")
