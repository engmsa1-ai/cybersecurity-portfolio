#!/usr/bin/env python3
"""Static migration checks for the Rust workspace; not a compiler or security certification."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
errors: list[str] = []

def require(condition: bool, message: str) -> None:
    if not condition:
        errors.append(message)

workspace = ROOT / "Cargo.toml"
require(workspace.is_file(), "root Cargo.toml is missing")
if workspace.is_file():
    text = workspace.read_text(encoding="utf-8")
    require('"backend-rust"' in text and '"portal-rust"' in text,
            "workspace must include the Rust API and Rust portal crates")

crates = {
    "backend-rust/Cargo.toml": [
        "axum", "jsonwebtoken", "reqwest", "serde", "sqlx", "tokio",
    ],
    "portal-rust/Cargo.toml": ["axum", "tokio", "tower-http"],
}
for manifest, dependencies in crates.items():
    path = ROOT / manifest
    require(path.is_file(), f"{manifest} is missing")
    if path.is_file():
        content = path.read_text(encoding="utf-8")
        require('edition = "2024"' in content, f"{manifest} must use Rust 2024")
        for dependency in dependencies:
            require(dependency + " =" in content,
                    f"{manifest} is missing dependency declaration: {dependency}")

backend_sources = [
    "src/main.rs", "src/lib.rs", "src/config.rs", "src/db.rs",
    "src/error.rs", "src/identity.rs", "src/state.rs",
    "src/tenant_context.rs", "src/auth/entra.rs",
    "src/routes/assignments.rs", "src/routes/audit.rs",
    "src/routes/control_assessments.rs", "src/routes/engagements.rs",
    "src/routes/evidence.rs", "src/routes/findings.rs",
    "src/routes/health.rs", "src/routes/identity.rs",
    "src/routes/membership_directory.rs", "src/routes/memberships.rs",
    "src/routes/remediation.rs", "src/routes/reports.rs",
    "src/routes/scope_items.rs", "src/routes/tenants.rs",
    "src/route_security_tests.rs",
]
for relative in backend_sources:
    require((ROOT / "backend-rust" / relative).is_file(),
            f"backend-rust/{relative} is missing")

portal_sources = ["src/main.rs", "assets/app.css", "README.md"]
for relative in portal_sources:
    require((ROOT / "portal-rust" / relative).is_file(),
            f"portal-rust/{relative} is missing")

auth = ROOT / "backend-rust/src/auth/entra.rs"
if auth.is_file():
    source = auth.read_text(encoding="utf-8")
    for marker in ["RS256", "MAX_JWKS_DOCUMENT_BYTES", "redirect(reqwest::redirect::Policy::none())",
                   "required_scope", "tenant_id"]:
        require(marker in source, f"Entra authentication guard missing: {marker}")

tenant = ROOT / "backend-rust/src/tenant_context.rs"
if tenant.is_file():
    source = tenant.read_text(encoding="utf-8")
    for marker in ["set_config('app.user_id'", "set_config('app.tenant_id'",
                   "status = 'active'", "TenantRole::from_database"]:
        require(marker in source, f"tenant isolation guard missing: {marker}")

lib = ROOT / "backend-rust/src/lib.rs"
if lib.is_file():
    source = lib.read_text(encoding="utf-8")
    for marker in ["/health/live", "/health/ready", "AUTHORIZATION",
                   "DefaultBodyLimit", "enforce_rate_limit",
                   "apply_security_headers", "build_router"]:
        require(marker in source, f"API runtime security marker missing: {marker}")

dockerfile = ROOT / "backend-rust/Dockerfile"
require(dockerfile.is_file(), "backend-rust/Dockerfile is missing")
if dockerfile.is_file():
    source = dockerfile.read_text(encoding="utf-8")
    for marker in ["COPY Cargo.toml Cargo.lock", "cargo build --locked --release",
                   "FROM alpine:3.25.1@", "RUN apk add --no-cache ca-certificates",
                   "USER 10001:10001"]:
        require(marker in source, f"Rust container hardening marker missing: {marker}")

portal_dockerfile = ROOT / "portal-rust/Dockerfile"
require(portal_dockerfile.is_file(), "portal-rust/Dockerfile is missing")
if portal_dockerfile.is_file():
    source = portal_dockerfile.read_text(encoding="utf-8")
    for marker in ["COPY Cargo.toml Cargo.lock", "cargo build --locked --release",
                   "FROM rust:1.94.1-bookworm@sha256:4ec71e955e6c08aeb238885083222ddff79d82eb87654a96c76e38e94da1a53b AS runtime",
                   "COPY --from=builder --chown=10001:10001",
                   "COPY portal-rust/assets ./portal-rust/assets",
                   "readelf -l", "USER 10001:10001"]:
        require(marker in source, f"Rust portal container hardening marker missing: {marker}")
    require("COPY portal/public/config.js ./portal/public/config.js" not in source,
            "Rust portal image must not copy the legacy JavaScript configuration")

for crate in ["backend-rust", "portal-rust"]:
    path = ROOT / crate
    if path.is_dir():
        forbidden = [p.relative_to(ROOT).as_posix() for p in path.rglob("*")
                     if p.is_file() and p.suffix.lower() in {".ts", ".tsx", ".mts", ".cts"}]
        require(not forbidden, f"TypeScript source remains in {crate}: {forbidden}")

if errors:
    print("Rust migration static validation FAILED:")
    for error in errors:
        print(f"- {error}")
    sys.exit(1)

print("PASS: Rust migration static invariants")
print("NOTE: This check does not compile Rust, execute integration tests, or certify runtime security.")
