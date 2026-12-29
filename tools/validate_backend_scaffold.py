#!/usr/bin/env python3
"""Dependency-free structural checks for the canonical Rust API.

This is a repository-shape guard, not a Rust compiler, SQL parser, or runtime
security test. Cargo CI remains authoritative for compilation and tests.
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

manifest = read("Cargo.toml")
rust_manifest = read("backend-rust/Cargo.toml")
library = read("backend-rust/src/lib.rs")
entrypoint = read("backend-rust/src/main.rs")
auth = read("backend-rust/src/auth/entra.rs")
tenant_context = read("backend-rust/src/tenant_context.rs")
dockerfile = read("backend-rust/Dockerfile")

require('[workspace]' in manifest and 'backend-rust' in manifest, "root Cargo workspace must include backend-rust")
require('edition = "2024"' in rust_manifest, "Rust API must use the declared Rust 2024 edition")
for dependency in ['axum', 'jsonwebtoken', 'sqlx', 'serde', 'tokio', 'tower-http']:
    require(dependency in rust_manifest, f"Rust runtime dependency missing: {dependency}")
require("pub fn build_router" in library, "Axum router factory is missing")
require("axum::serve" in entrypoint, "Rust API server entrypoint is missing")
require("pub mod auth;" in library and "AuthenticatedPrincipal" in auth, "authenticated principal extractor must be exposed by the Rust auth module")
require("RS256" in auth and "https_only(true)" in auth, "Entra RS256 / HTTPS-only key retrieval guard is missing")
require("set_config('app.user_id'" in tenant_context, "transaction-local user RLS context is missing")
require("set_config('app.tenant_id'" in tenant_context, "transaction-local tenant RLS context is missing")
require("FORCE ROW LEVEL SECURITY" in read("database/migrations/001_initial_schema.sql"), "database FORCE RLS policy is missing")
require("USER" in dockerfile and "global-line-assessment-api" in dockerfile, "Rust container must define the API binary and non-root runtime user")
require(not (ROOT / "backend/package.json").exists(), "retired backend npm manifest must not return")
require(not (ROOT / "backend/package-lock.json").exists(), "retired backend npm lockfile must not return")
require(not (ROOT / "backend/tsconfig.json").exists(), "retired backend TypeScript compiler config must not return")
require(not (ROOT / "backend/test").exists(), "retired backend TypeScript tests must not return")
require(not (ROOT / "backend/src").exists(), "legacy TypeScript backend source directory must not return")

required_routes = [
    "assignments", "audit", "control_assessments", "engagements", "evidence",
    "findings", "health", "identity", "membership_directory", "memberships",
    "remediation", "reports", "scope_items", "tenants",
]
for route in required_routes:
    require((ROOT / f"backend-rust/src/routes/{route}.rs").is_file(),
            f"Rust route module is missing: {route}")

if ERRORS:
    print("Rust backend structural validation FAILED:")
    for error in ERRORS:
        print(f"- {error}")
    sys.exit(1)

print("PASS: canonical Rust backend workspace, runtime, auth, RLS context, and route modules are present.")
print("NOTE: this structural check does not replace Cargo tests, PostgreSQL integration tests, or staging validation.")
