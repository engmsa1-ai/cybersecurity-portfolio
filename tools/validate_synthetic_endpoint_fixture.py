#!/usr/bin/env python3
"""Validate synthetic endpoint baseline documentation data; no endpoint access."""
from __future__ import annotations
import json
import sys
from pathlib import Path
from datetime import datetime

ALLOWED = {"pass", "fail", "review_required", "not_tested"}
EXPECTED_IDS = {f"EP-{i:02d}" for i in range(1, 8)}

def main() -> int:
    default = Path(__file__).resolve().parents[1] / (
        "projects/03-endpoint-security/implementation/synthetic-endpoint-baseline-001.json"
    )
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else default
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("dataset_type") != "synthetic_training_fixture":
        raise ValueError("dataset_type must be synthetic_training_fixture")
    if data.get("is_live_endpoint_data") is not False:
        raise ValueError("is_live_endpoint_data must be false")
    if data.get("collection_method") != "authored example; no endpoint queried":
        raise ValueError("fixture must declare that no endpoint was queried")
    datetime.fromisoformat(data["observed_at"].replace("Z", "+00:00"))
    controls = data.get("controls")
    if not isinstance(controls, list) or len(controls) != 7:
        raise ValueError("exactly seven endpoint controls are required")
    ids = [c.get("control_id") for c in controls]
    if set(ids) != EXPECTED_IDS or len(ids) != len(set(ids)):
        raise ValueError("control IDs must be unique EP-01 through EP-07")
    for control in controls:
        if control.get("status") not in ALLOWED:
            raise ValueError(f"invalid status for {control.get('control_id')}")
        for field in ("name", "expected", "evidence", "risk_if_unverified"):
            if not isinstance(control.get(field), str) or not control[field].strip():
                raise ValueError(f"{control.get('control_id')} missing {field}")
    limitations = data.get("limitations")
    if not isinstance(limitations, list) or len(limitations) < 3:
        raise ValueError("fixture must include explicit synthetic-data limitations")
    print("PASS: synthetic endpoint fixture schema, control IDs, statuses, and limitations.")
    print("No endpoint was queried; this is static fixture validation only.")
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, KeyError, json.JSONDecodeError, ValueError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
