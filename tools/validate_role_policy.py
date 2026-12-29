#!/usr/bin/env python3
"""Static policy-shape checks for Rust tenant authorization.

These checks complement (and do not replace) Rust unit tests and PostgreSQL RLS
integration tests. They intentionally inspect the canonical Rust sources only.
"""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
ERRORS: list[str] = []

def require(condition: bool, message: str) -> None:
    if not condition:
        ERRORS.append(message)

def read(relative: str) -> str:
    path = ROOT / relative
    require(path.is_file(), f"{relative} is missing")
    return path.read_text(encoding="utf-8") if path.is_file() else ""

role_source = read("backend-rust/src/tenant_context.rs")
router = read("backend-rust/src/lib.rs")
route_names = [
    "assignments", "audit", "control_assessments", "engagements", "evidence",
    "findings", "memberships", "membership_directory", "remediation",
    "reports", "scope_items", "tenants",
]
for route in route_names:
    source = read(f"backend-rust/src/routes/{route}.rs")
    require("AuthenticatedPrincipal" in source,
            f"{route} route must require an authenticated principal")
    require("begin_for_tenant" in source,
            f"{route} route must establish verified tenant context")

for role in ["TenantAdministrator", "EngagementManager", "Assessor", "Reviewer", "ClientViewer"]:
    require(role in role_source, f"Rust role matrix is missing {role}")

for guard in [
    "require_engagement_management",
    "require_assessment",
    "require_review",
    "require_view",
    "checked_role",
]:
    require(guard in role_source, f"Rust authorization guard is missing {guard}")

for capability in ["can_manage_engagements", "can_assess", "can_review", "can_view"]:
    require(capability in role_source, f"Rust role capability is missing {capability}")

require("publish_disabled" in router,
        "report publication must remain explicitly disabled until immutable artifact controls are verified")
require("reports::pdf" in router and "reports::preview" in router,
        "report preview and PDF routes must remain explicitly registered for contract testing")
require("set_config('app.user_id'" in role_source and "set_config('app.tenant_id'" in role_source,
        "tenant context must be transaction-local and installed after membership verification")
require(not (ROOT / "backend/test").exists(),
        "retired TypeScript backend tests must not be treated as the authorization test suite")
require(not (ROOT / "backend/src").exists(),
        "legacy TypeScript backend source must not return")

if ERRORS:
    print("RUST ROLE POLICY VALIDATION FAILED")
    for error in ERRORS:
        print(f"- {error}")
    sys.exit(1)

print("PASS: Rust tenant-scoped routes require authenticated principals and verified tenant context.")
print("PASS: Rust role matrix and deny-by-default guards are present.")
print("NOTE: PostgreSQL RLS and route behavior still require executable integration tests.")
