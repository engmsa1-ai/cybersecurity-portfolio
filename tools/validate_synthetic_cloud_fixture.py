#!/usr/bin/env python3
"""Validate the structure and safety labels of a synthetic cloud fixture."""
import json
import sys
from datetime import datetime
from pathlib import Path

FIXTURE = Path("projects/04-cloud-security/implementation/synthetic-cloud-baseline-001.json")
EXPECTED_IDS = {f"CL-{n:02d}" for n in range(1, 8)}
STATUSES = {"pass", "review_required", "not_tested"}

def fail(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)

def main() -> None:
    try:
        data = json.loads(FIXTURE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"cannot read valid JSON fixture: {exc}")
    if data.get("dataset_id") != "CLOUD-SYNTH-001":
        fail("unexpected dataset_id")
    if data.get("dataset_type") != "synthetic_cloud_training_fixture":
        fail("dataset_type must identify a synthetic training fixture")
    if data.get("is_live_tenant_data") is not False:
        fail("is_live_tenant_data must be false")
    if not data.get("tenant_alias") or not data.get("provider"):
        fail("tenant alias and provider label are required")
    try:
        stamp = datetime.fromisoformat(data["observed_at"].replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            fail("observed_at must include a timezone")
    except (KeyError, ValueError, TypeError):
        fail("observed_at must be a valid timezone-aware ISO-8601 timestamp")
    controls = data.get("controls")
    if not isinstance(controls, list) or len(controls) != 7:
        fail("exactly seven controls are required")
    ids = [item.get("control_id") for item in controls]
    if set(ids) != EXPECTED_IDS or len(ids) != len(set(ids)):
        fail("control IDs must be unique and exactly CL-01 through CL-07")
    for item in controls:
        for key in ("name", "expected", "evidence", "risk_if_unverified"):
            if not isinstance(item.get(key), str) or not item[key].strip():
                fail(f"{item.get('control_id')}: {key} must be non-empty text")
        if item.get("status") not in STATUSES:
            fail(f"{item.get('control_id')}: invalid status")
    limitations = data.get("limitations")
    if not isinstance(limitations, list) or len(limitations) < 3:
        fail("at least three explicit limitations are required")
    joined = " ".join(limitations).lower()
    if "no cloud account" not in joined or "not evidence" not in joined:
        fail("limitations must state no tenant access and no real-posture claim")
    print("PASS: synthetic cloud fixture structure and safety labels are valid")
    print(f"Controls: {len(controls)} | Synthetic only | No tenant queried")

if __name__ == "__main__":
    main()
