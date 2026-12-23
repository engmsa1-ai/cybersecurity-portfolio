#!/usr/bin/env python3
"""Validate the assessment evidence-register template without inspecting real evidence."""
import csv
import sys
from pathlib import Path

PATH = Path("docs/assessment-evidence-register-template.csv")
REQUIRED = {
    "evidence_id", "assessment_id", "control_id", "asset_alias", "evidence_type",
    "description", "source_owner", "collected_at_utc", "reviewed_by",
    "reviewed_at_utc", "integrity_reference", "sensitivity", "redaction_status",
    "verification_status", "limitations", "retention_until",
}
ALLOWED_STATUS = {"Unverified", "Verified", "Rejected", "Needs-follow-up"}

def main():
    try:
        with PATH.open(newline="", encoding="utf-8") as stream:
            reader = csv.DictReader(stream)
            headers = set(reader.fieldnames or [])
            if headers != REQUIRED:
                raise ValueError(f"unexpected headers; missing={sorted(REQUIRED-headers)}, extra={sorted(headers-REQUIRED)}")
            rows = list(reader)
        if not rows:
            raise ValueError("template must contain a clearly illustrative row")
        ids = [row["evidence_id"].strip() for row in rows]
        if any(not item for item in ids) or len(ids) != len(set(ids)):
            raise ValueError("evidence_id values must be non-empty and unique")
        for row in rows:
            if row["verification_status"] not in ALLOWED_STATUS:
                raise ValueError(f"invalid verification_status for {row['evidence_id']}")
            if row["verification_status"] == "Verified" and not row["reviewed_by"].strip():
                raise ValueError("Verified evidence must identify a reviewer")
            if row["integrity_reference"].strip() and "demo" in row["assessment_id"].lower():
                raise ValueError("do not attach real integrity references to demo rows")
        print(f"PASS: evidence register schema and {len(rows)} illustrative row(s) validated.")
        print("LIMITATION: this validates register structure only; it does not authenticate or review evidence.")
        return 0
    except (OSError, ValueError, csv.Error) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
