#!/usr/bin/env python3
"""Validate SOC synthetic fixture structure and derived executive KPI counts."""
import json
from collections import Counter
from pathlib import Path

FIXTURE = Path("projects/02-soc-monitoring-wazuh/implementation/synthetic-events-001.json")


def main():
    data = json.loads(FIXTURE.read_text(encoding="utf-8"))
    events = data["events"]
    ids = [e["event_id"] for e in events]
    assert data.get("is_live_telemetry") is False, "fixture must remain explicitly synthetic"
    assert len(events) == 10, f"expected 10 events in this version, found {len(events)}"
    assert len(ids) == len(set(ids)), "event IDs must be unique"
    dispositions = Counter(e["expected_disposition"] for e in events)
    severities = Counter(e["expected_severity"] for e in events)
    agents = {e["agent_id"] for e in events}
    aliases = {e["user_alias"] for e in events}
    alert_events = [e for e in events if e["expected_disposition"] == "alert"]
    no_alert_events = [e for e in events if e["expected_disposition"] == "no_alert"]
    assert dispositions == {"alert": 4, "no_alert": 6}, f"unexpected disposition counts: {dispositions}"
    assert severities == {"informational": 6, "low": 3, "medium": 1}, f"unexpected severity counts: {severities}"
    assert len(agents) == 2, f"expected 2 fictional agents, found {len(agents)}"
    assert len(aliases) == 6, f"expected 6 fictional aliases, found {len(aliases)}"
    assert {e["event_id"] for e in alert_events} == {"SYN-004", "SYN-005", "SYN-006", "SYN-007"}
    assert "SYN-010" in {e["event_id"] for e in no_alert_events}, "isolated failure control must remain no-alert"
    assert all(e["source_ip"].startswith(("192.0.2.", "198.51.100.", "203.0.113.")) for e in events)
    print("PASS: synthetic SOC fixture is explicitly non-live")
    print(f"PASS: {len(events)} events; alert-labelled={dispositions['alert']}; no-alert-labelled={dispositions['no_alert']}")
    print(f"PASS: severity={dict(severities)}; agents={len(agents)}; fictional aliases={len(aliases)}")
    print("PASS: positive and negative detection fixture IDs match the documented exercise")
    print("NOTE: these are authored expected labels, not measured SIEM results")


if __name__ == "__main__":
    main()
