#!/usr/bin/env python3
"""Fail closed if the Rust release path regresses to Node.js/Vite tooling."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = (
    ROOT / ".github/workflows/release-candidate.yml",
    ROOT / ".github/workflows/dependency-security.yml",
    ROOT / ".github/workflows/rust-workspace-quality.yml",
)
FORBIDDEN = re.compile(
    r"(?i)(?:\bnpm\b|\bnpx\b|\bnode(?:js)?\b|\bvite\b|package-lock\.json|portal/package\.json)"
)

def main() -> int:
    failures = []
    for path in WORKFLOWS:
        if not path.is_file():
            failures.append(f"missing required workflow: {path.relative_to(ROOT)}")
            continue
        content = path.read_text(encoding="utf-8")
        for number, line in enumerate(content.splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith("#"):
                continue
            if FORBIDDEN.search(line):
                failures.append(
                    f"{path.relative_to(ROOT)}:{number}: Node.js/Vite reference in Rust release workflow"
                )

    workspace = ROOT / "Cargo.toml"
    portal_manifest = ROOT / "portal-rust/Cargo.toml"
    portal_dockerfile = ROOT / "portal-rust/Dockerfile"
    for required in (workspace, portal_manifest, portal_dockerfile):
        if not required.is_file():
            failures.append(f"missing Rust release input: {required.relative_to(ROOT)}")

    if portal_dockerfile.is_file():
        dockerfile = portal_dockerfile.read_text(encoding="utf-8")
        if re.search(r"(?im)^\s*COPY\s+.*(?:portal/|package\.json|node_modules)", dockerfile):
            failures.append("portal-rust/Dockerfile must not copy legacy browser assets or Node manifests")

    if failures:
        print("Rust-only release-path verification failed:", file=sys.stderr)
        for failure in failures:
            print(f"- {failure}", file=sys.stderr)
        return 1

    print("Rust-only release path verified: Cargo workspace and Rust portal container; no Node.js/Vite steps.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
