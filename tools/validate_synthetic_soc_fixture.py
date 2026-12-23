#!/usr/bin/env python3
"""Validate the repository's synthetic SOC fixture using Python's standard library.

This checks authored training data only. It does not connect to endpoints, Wazuh,
a SIEM, or any external service.
"""
from __future__ import annotations

import ipaddress
import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

DOC_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)
REQUIRED = {
    "event_id", "timestamp", "agent_id", "event_type", "user_alias",
    "source_ip", "outcome", "event_code", "expected_disposition",
    "expected_severity", "context",
}


def fail(message: str) -> None:
    raise ValueError(message)


def main() -> int:
    default = Path(__file__).resolve().parents[1] / (
        "projects/02-soc-monitoring-wazuh/implementation/synthetic-events-001.json"
    )
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else default
    data = json.loads(path.read_text(encoding="utf-8"))

    if data.get("dataset_type") != "synthetic_training_fixture":
        fail("dataset_type must identify this as a synthetic training fixture")
    if data.get("is_live_telemetry") is not False:
        fail("is_live_telemetry must be false")

    events = data.get("events")
    if not isinstance(events, list) or not events:
        fail("events must be a non-empty array")

    ids = []
    dispositions = Counter()
    for index, event in enumerate(events, start=1):
        missing = REQUIRED - set(event)
        if missing:
            fail(f"event {index} missing fields: {sorted(missing)}")
        ids.append(event["event_id"])

        timestamp = event["timestamp"]
        if not timestamp.endswith("Z"):
            fail(f"{event['event_id']}: timestamp must be UTC and end in Z")
        datetime.fromisoformat(timestamp.replace("Z", "+00:00"))

        address = ipaddress.ip_address(event["source_ip"])
        if address.version != 4 or not any(address in network for network in DOC_NETWORKS):
            fail(f"{event['event_id']}: source_ip is outside documentation-only ranges")

        if event["expected_disposition"] not in {"alert", "no_alert"}:
            fail(f"{event['event_id']}: invalid expected_disposition")
        dispositions[event["expected_disposition"]] += 1

    if len(ids) != len(set(ids)):
        fail("event_id values must be unique")
    if dispositions != Counter({"alert": 4, "no_alert": 6}):
        fail(f"unexpected expected-disposition counts: {dict(dispositions)}")

    by_id = {event["event_id"]: event for event in events}
    repeated = [by_id[event_id] for event_id in ("SYN-004", "SYN-005", "SYN-006")]
    keys = {(e["agent_id"], e["user_alias"], e["source_ip"]) for e in repeated}
    if len(keys) != 1 or any(e["expected_disposition"] != "alert" for e in repeated):
        fail("DET-01 fixture must contain three alert-labelled records for one account/source")
    if by_id["SYN-010"]["expected_disposition"] != "no_alert":
        fail("single-failure control SYN-010 must remain no_alert")
    if by_id["SYN-007"]["expected_disposition"] != "alert":
        fail("disabled-account fixture SYN-007 must be labelled alert")

    print(
        "PASS: synthetic SOC fixture structure, timestamps, documentation IPs, "
        "unique IDs, expected labels, and core controls are valid."
    )
    print(f"Events: {len(events)} | Expected alert records: {dispositions['alert']} "
          f"| Expected no-alert records: {dispositions['no_alert']}")
    print("This is static fixture validation, not Wazuh or SIEM runtime validation.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
