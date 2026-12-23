#!/usr/bin/env python3
"""Static schema checks for the public, synthetic control-assessment matrix."""
import csv
import sys
from pathlib import Path

PATH = Path("docs/control-assessment-matrix.csv")
EXPECTED = {
    "control_id", "domain", "control_name", "objective", "assessment_question",
    "expected_evidence", "implementation_score", "evidence_confidence",
    "control_owner_alias", "finding_status", "notes",
}
STATUSES = {"Not-assessed", "In-progress", "Needs-improvement", "Meets-expectation", "Out-of-scope"}

def main():
    try:
        with PATH.open(newline="", encoding="utf-8") as stream:
            reader = csv.DictReader(stream)
            if set(reader.fieldnames or []) != EXPECTED:
                raise ValueError("CSV columns do not match the required control matrix schema")
            rows = list(reader)
        if len(rows) < 5:
            raise ValueError("expected at least five illustrative controls")
        ids = [row["control_id"].strip() for row in rows]
        if any(not value for value in ids) or len(ids) != len(set(ids)):
            raise ValueError("control_id values must be non-empty and unique")
        for row in rows:
            score = int(row["implementation_score"])
            confidence = int(row["evidence_confidence"])
            if score not in range(6) or confidence not in range(4):
                raise ValueError(f"invalid score for {row['control_id']}")
            if row["finding_status"] not in STATUSES:
                raise ValueError(f"invalid finding_status for {row['control_id']}")
            if not row["control_owner_alias"].strip():
                raise ValueError(f"missing owner alias for {row['control_id']}")
        print(f"PASS: control matrix schema and {len(rows)} illustrative controls validated.")
        print("LIMITATION: this checks structure only; it does not assess controls or authenticate evidence.")
        return 0
    except (OSError, ValueError, csv.Error) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
