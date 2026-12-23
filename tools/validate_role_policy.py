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
        "/tenants/:tenantId/engagements/:engagementId/reports",
        "/tenants/:tenantId/reports/:reportId/preview",
        "/tenants/:tenantId/reports/:reportId/pdf",
    ],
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
        if 'context.role === "client_viewer"' not in block or not any(code in block for code in ["403", "404"]):
            failures.append(f"Missing explicit client_viewer deny guard for {route} in {relative}")

reports = (ROOT / "backend/src/routes/reports.ts").read_text(encoding="utf-8")
if "status = 'published'" not in reports or "context.role" not in reports:
    failures.append("Report listing must filter client_viewer results to published reports")

audit = (ROOT / "backend/src/routes/audit.ts").read_text(encoding="utf-8")
if not all(role in audit for role in ["tenant_administrator", "reviewer"]):
    failures.append("Audit-event reads must remain restricted to administrator/reviewer roles")

if failures:
    print("ROLE POLICY VALIDATION FAILED")
    for failure in failures:
        print(f"- {failure}")
    sys.exit(1)

print("PASS: sensitive tenant read routes enforce the client_viewer deny-by-default policy.")
print("PASS: client_viewer report listings are limited to published reports.")
print("PASS: audit-event reads remain role-restricted.")
