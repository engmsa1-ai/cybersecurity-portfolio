from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]

ROUTE_GUARDS = {
    "backend/src/routes/engagements.ts": ["/tenants/:tenantId/engagements"],
    "backend/src/routes/findings.ts": ["/tenants/:tenantId/engagements/:engagementId/findings"],
    "backend/src/routes/evidence.ts": [
        "/tenants/:tenantId/engagements/:engagementId/evidence",
        "/tenants/:tenantId/engagements/:engagementId/evidence/:evidenceId",
    ],
    "backend/src/routes/control-assessments.ts": [
        "/tenants/:tenantId/engagements/:engagementId/control-assessments",
    ],
    "backend/src/routes/remediation.ts": [
        "/tenants/:tenantId/findings/:findingId/remediation-actions",
    ],
    "backend/src/routes/reports.ts": [
        "/tenants/:tenantId/reports/:reportId/submit",
        "/tenants/:tenantId/reports/:reportId/approve",
        "/tenants/:tenantId/reports/:reportId/publish",
    ],
}

REPORT_ROLE_ALLOWLISTS = {
    "/tenants/:tenantId/reports/:reportId/submit": ['"tenant_administrator", "engagement_manager"'],
    "/tenants/:tenantId/reports/:reportId/approve": ['"reviewer", "tenant_administrator"'],
    "/tenants/:tenantId/reports/:reportId/publish": ['context.role !== "tenant_administrator"'],
}

failures = []
for relative, route_paths in ROUTE_GUARDS.items():
    source = (ROOT / relative).read_text(encoding="utf-8")
    for route in route_paths:
        start = source.find(route)
        if start < 0:
            failures.append(f"Missing protected route {route} in {relative}")
            continue
        next_route = re.search(r"\n\s*app\.(?:get|post|put|patch|delete)<", source[start + len(route):])
        end = start + len(route) + next_route.start() if next_route else len(source)
        block = source[start:end]
        if relative == "backend/src/routes/reports.ts" and route in REPORT_ROLE_ALLOWLISTS:
            expected = REPORT_ROLE_ALLOWLISTS[route]
            if not any(check in block for check in expected) or not any(code in block for code in ["403", "503"]):
                failures.append(f"Missing explicit role allowlist/deny guard for {route} in {relative}")
        elif 'context.role === "client_viewer"' not in block or not any(code in block for code in ["403", "404", "503"]):
            failures.append(f"Missing explicit client_viewer deny guard for {route} in {relative}")

reports = (ROOT / "backend/src/routes/reports.ts").read_text(encoding="utf-8")
if "status = 'published'" not in reports or "context.role" not in reports:
    failures.append("Report listing must filter client_viewer results to published reports")
for route in [
    '"/tenants/:tenantId/reports/:reportId/preview"',
    '"/tenants/:tenantId/reports/:reportId/pdf"',
]:
    start = reports.find(route)
    if start < 0:
        failures.append(f"Missing report delivery route {route}")
        continue
    next_route = re.search(r"\\n\\s*app\\.(?:get|post|put|patch|delete)<", reports[start + len(route):])
    end = start + len(route) + next_route.start() if next_route else len(reports)
    block = reports[start:end]
    if 'context.role === "client_viewer" && item.status !== "published"' not in block:
        failures.append(f"Client viewer published-status guard missing in {route}")

migration = (ROOT / "database/migrations/006_engagement_assignments.sql").read_text(encoding="utf-8")
if "app_can_access_engagement" not in migration or "ea.status = 'active'" not in migration:
    failures.append("Published client report access must be backed by active engagement assignment RLS")

audit = (ROOT / "backend/src/routes/audit.ts").read_text(encoding="utf-8")
if not all(role in audit for role in ["tenant_administrator", "reviewer"]):
    failures.append("Audit-event reads must remain restricted to administrator/reviewer roles")

assignments = (ROOT / "backend/src/routes/assignments.ts").read_text(encoding="utf-8")
assignment_policy = (ROOT / "backend/src/auth/assignment-policy.ts").read_text(encoding="utf-8")
assignment_migration = migration
app_source = (ROOT / "backend/src/app.ts").read_text(encoding="utf-8")
assignment_tests = (ROOT / "backend/test/assignment-policy.test.ts").read_text(encoding="utf-8")

for method in ["app.get<", "app.post<", "app.delete<"]:
    if method not in assignments:
        failures.append(f"Missing assignment lifecycle route method: {method}")
for route in [
    "/tenants/:tenantId/engagements/:engagementId/assignments",
    "/tenants/:tenantId/engagements/:engagementId/assignments/:assignmentId",
]:
    if route not in assignments:
        failures.append(f"Missing engagement assignment API route: {route}")
if "canGrantAssignmentRole(context, body.data.assignmentRole)" not in assignments:
    failures.append("Assignment creation must enforce role delegation policy.")
if "status = 'active' FOR KEY SHARE" not in assignments or "String(target.rows[0].role) !== body.data.assignmentRole" not in assignments:
    failures.append("Assignment creation must validate an active, role-matching tenant membership.")
if "status = 'revoked', revoked_at = now()" not in assignments:
    failures.append("Assignment revocation must be soft-revocation with timestamp.")
if "assignmentRoutes" not in app_source:
    failures.append("Assignment routes must be registered in the Fastify application.")
if "engagement.assignment.created" not in assignment_migration or "engagement.assignment.revoked" not in assignment_migration:
    failures.append("Database migration must append assignment lifecycle audit events.")
if "assignment_insert_manager_only" not in assignment_migration or "app_can_manage_engagement" not in assignment_migration:
    failures.append("Database must enforce manager/admin-only assignment writes.")
if "actor.role = 'tenant_administrator'" not in assignment_migration or "NEW.assignment_role IN ('assessor','client_viewer')" not in assignment_migration:
    failures.append("Database must prevent engagement managers from granting elevated roles.")
if "engagement_manager" not in assignment_policy or "client_viewer" not in assignment_tests:
    failures.append("Assignment role policy unit tests are missing.")

if failures:
    print("ROLE POLICY VALIDATION FAILED")
    for failure in failures:
        print(f"- {failure}")
    sys.exit(1)

print("PASS: sensitive tenant read routes enforce client_viewer deny-by-default policy, except assigned published reports.")
print("PASS: client_viewer report listing, preview, and PDF are restricted to published reports and active assignment RLS.")
print("PASS: audit-event reads remain role-restricted.")
print("PASS: assignment API lifecycle, delegation, RLS, and audit invariants are present.")
