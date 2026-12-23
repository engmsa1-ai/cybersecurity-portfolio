#!/usr/bin/env python3
"""Validate the synthetic risk register's schema, score arithmetic and labels."""
import json
from pathlib import Path

FILE = Path("docs/synthetic-risk-register-example.json")
BANDS = ((1, 4, "low"), (5, 9, "moderate"), (10, 16, "high"), (17, 25, "critical"))
TREATMENTS = {"mitigate", "avoid", "transfer_share", "accept"}
EVIDENCE = {"verified", "partially_verified", "not_verified", "not_applicable"}
STATUSES = {"open", "in_progress", "accepted", "closed"}


def band(score):
    for low, high, label in BANDS:
        if low <= score <= high:
            return label
    raise ValueError(f"score outside 1-25: {score}")


def main():
    data = json.loads(FILE.read_text(encoding="utf-8"))
    assert data.get("is_real_assessment") is False, "example must remain explicitly synthetic"
    assert data.get("dataset_type") == "synthetic_training_example"
    risks = data["risks"]
    ids = [risk["risk_id"] for risk in risks]
    assert len(ids) == len(set(ids)), "risk IDs must be unique"
    assert len(risks) == 5, f"expected five illustrative risks, found {len(risks)}"
    for risk in risks:
        for prefix in ("inherent", "residual"):
            likelihood = risk[f"{prefix}_likelihood"]
            impact = risk[f"{prefix}_impact"]
            score = risk[f"{prefix}_score"]
            assert isinstance(likelihood, int) and 1 <= likelihood <= 5
            assert isinstance(impact, int) and 1 <= impact <= 5
            assert score == likelihood * impact, f"{risk['risk_id']}: {prefix} score mismatch"
            assert risk[f"{prefix}_band"] == band(score), f"{risk['risk_id']}: {prefix} band mismatch"
        assert risk["treatment"] in TREATMENTS
        assert risk["evidence_state"] in EVIDENCE
        assert risk["status"] in STATUSES
        assert risk["risk_id"].startswith("RSK-SYN-")
        assert risk["evidence_state"] == "not_verified", "fictional examples must not imply evidence verification"
        assert risk["evidence_reference"] is None, "do not invent evidence references"
    assert len(data.get("limitations", [])) >= 3
    print(f"PASS: {len(risks)} synthetic risks; unique IDs and schema accepted")
    print("PASS: inherent/residual scores and risk bands are arithmetically consistent")
    print("PASS: treatment, evidence and status vocabularies are valid")
    print("NOTE: example scores are fictional; no real organization was assessed")


if __name__ == "__main__":
    main()
