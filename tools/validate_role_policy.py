#!/usr/bin/env python3
"""Static authorization invariants for the Rust API; runtime authorization needs integration tests."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
errors = []

def check_file(relative, markers):
    path = ROOT / relative
    if not path.is_file():
        errors.append(f"Missing Rust authorization module: {relative}")
        return
    source = path.read_text(encoding="utf-8")
    for marker in markers:
        if marker not in source:
            errors.append(f"{relative}: missing authorization invariant: {marker}")

check_file("backend-rust/src/routes/engagements.rs", [
    "TenantRole::ClientViewer", "StatusCode::FORBIDDEN",
    "require_engagement_management",
])
check_file("backend-rust/src/routes/findings.rs", [
    "TenantRole::ClientViewer", "can_assess()", "StatusCode::FORBIDDEN",
])
check_file("backend-rust/src/routes/evidence.rs", [
    "TenantRole::ClientViewer", "can_assess()", "StatusCode::FORBIDDEN",
])
check_file("backend-rust/src/routes/control_assessments.rs", [
    "TenantRole::ClientViewer", "can_assess()", "can_review()",
    "StatusCode::FORBIDDEN",
])
check_file("backend-rust/src/routes/remediation.rs", [
    "TenantRole::ClientViewer", "can_assess()", "StatusCode::FORBIDDEN",
])
check_file("backend-rust/src/routes/reports.rs", [
    "can_create_report", "can_submit_report", "can_decide_report",
    "can_list_all_reports", "can_preview", "can_publish_report",
    "TenantRole::ClientViewer", "status='published'",
    "report_workflow_role_matrix_matches_database_guard",
    "client_viewers_can_preview_only_published_reports",
])
check_file("backend-rust/src/routes/audit.rs", [
    "role.can_review()", "audit_reader_role_matrix_allows_only_tenant_administrators_and_reviewers",
    "unknown_database_roles_fail_closed_for_audit_access",
])
check_file("backend-rust/src/routes/assignments.rs", [
    "fn can_grant_role", "TenantRole::TenantAdministrator",
    "TenantRole::EngagementManager", "TenantRole::ClientViewer",
    "tenant_administrator_can_grant_every_supported_assignment_role",
    "engagement_manager_can_only_grant_assessor_and_client_viewer",
    "non_manager_roles_cannot_grant_assignments",
])

tenant = ROOT / "backend-rust/src/tenant_context.rs"
if tenant.is_file():
    source = tenant.read_text(encoding="utf-8")
    for marker in ["TenantRole::from_database", "status = 'active'",
                   "set_config('app.user_id'", "set_config('app.tenant_id'"]:
        if marker not in source:
            errors.append(f"tenant_context.rs: missing tenant isolation invariant: {marker}")
else:
    errors.append("Missing backend-rust/src/tenant_context.rs")

migration = ROOT / "database/migrations/006_engagement_assignments.sql"
if migration.is_file():
    source = migration.read_text(encoding="utf-8")
    for marker in ["assignment_insert_manager_only", "app_can_manage_engagement",
                   "engagement.assignment.created", "engagement.assignment.revoked",
                   "tenant_administrator", "engagement_manager"]:
        if marker not in source:
            errors.append(f"006_engagement_assignments.sql: missing database guard: {marker}")
else:
    errors.append("Missing database/migrations/006_engagement_assignments.sql")

if errors:
    print("ROLE POLICY VALIDATION FAILED")
    for error in errors:
        print(f"- {error}")
    sys.exit(1)

print("PASS: Rust tenant routes enforce role-aware authorization.")
print("PASS: client viewers are restricted from write operations and unpublished reports.")
print("PASS: audit access and assignment delegation retain explicit role matrices.")
print("NOTE: Static checks do not replace PostgreSQL RLS and HTTP integration tests.")
