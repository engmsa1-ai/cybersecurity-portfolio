#!/usr/bin/env python3
"""Keep the legacy portal inventory explicit until Rust feature parity is accepted."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
GATE = ROOT / "docs/RUST-PORTAL-REMOVAL-GATE.md"
LEGACY = (
    "portal/package.json",
    "portal/package-lock.json",
    "portal/vite.config.js",
    "portal/public/config.js",
    "portal/src/main.js",
    "portal/index.html",
    "portal/src/style.css",
)

def main() -> int:
    if not GATE.is_file():
        print("Missing Rust portal removal gate document.", file=sys.stderr)
        return 1

    document = GATE.read_text(encoding="utf-8")
    errors = []
    for relative in LEGACY:
        path = ROOT / relative
        if not path.is_file():
            errors.append(f"legacy file disappeared before its documented parity gate: {relative}")
        if f"`{relative}`" not in document:
            errors.append(f"legacy inventory is undocumented: {relative}")

    if errors:
        print("Legacy-removal gate verification failed:", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1

    print("Legacy portal inventory is complete and removal remains gated on Rust feature parity.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
