#!/usr/bin/env python3
"""Static, non-invasive checks for the five defensive portfolio project packs.

This validator does not connect to networks, execute PowerShell, deploy cloud
resources, configure devices, or run an application. It checks repository
artifacts and selected safety invariants only.
"""
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
errors = []

def read(rel):
    path = ROOT / rel
    if not path.is_file():
        errors.append(f"MISSING: {rel}")
        return ""
    return path.read_text(encoding="utf-8")

def require(condition, message):
    if condition:
        print(f"PASS: {message}")
    else:
        errors.append(f"FAIL: {message}")

# 1. Enterprise network: inspect the illustrative configuration only.
ios = read("projects/01-enterprise-network-security/implementation/sample-ios-lab-config.txt")
for vlan in ("vlan 10", "vlan 20", "vlan 30", "vlan 40", "vlan 60"):
    require(vlan in ios, f"network template contains {vlan}")
require("transport input ssh" in ios and "access-class LAB-ADMIN-SSH in" in ios,
        "network management template restricts VTY access and uses SSH")
require("permit 10.40.0.0 0.0.0.255" in ios and "deny any log" in ios,
        "network management ACL allows only the documented admin subnet")
require(all(x in ios for x in ("192.0.2.", "198.51.100.", "203.0.113.")),
        "network example uses reserved documentation address ranges")
require(not re.search(r"(?im)^\s*transport\s+input\s+.*\btelnet\b", ios),
        "network template does not enable Telnet on VTY lines")
require(not re.search(r"(?im)^\s*(?:enable\s+password|username\s+\S+\s+password)\b", ios),
        "network template contains no inline IOS password statements")

# 2. SOC: parse XML and validate the illustrative rule's basic structure.
xml_text = read("projects/02-soc-monitoring-wazuh/implementation/local_rules_example.xml")
require("<!DOCTYPE" not in xml_text.upper() and "<!ENTITY" not in xml_text.upper(),
        "Wazuh XML example contains no DTD or entity declarations")
try:
    root = ET.fromstring(xml_text)
    rules = root.findall(".//rule")
    require(root.tag == "group" and len(rules) == 1,
            "Wazuh XML has one rule inside a group")
    if rules:
        rule = rules[0]
        require(rule.get("id", "").isdigit(), "Wazuh rule ID is numeric")
        level = rule.get("level", "")
        require(level.isdigit() and 0 <= int(level) <= 15,
                "Wazuh rule level is within the documented 0-15 range")
        fields = [f for f in rule.findall("field") if f.get("name") == "win.system.eventID" and (f.text or "").strip() == "^4625$"]
        require(bool(fields), "Wazuh rule matches the stated Windows failed-logon event field")
except ET.ParseError as exc:
    errors.append(f"FAIL: Wazuh XML is not well-formed: {exc}")

# 3. Endpoint: static inspection only; never execute the PowerShell script here.
ps = read("projects/03-endpoint-security/implementation/Read-Only-Endpoint-Audit.ps1")
for cmd in ("Get-CimInstance", "Get-NetFirewallProfile", "Get-MpComputerStatus", "Get-BitLockerVolume"):
    require(cmd in ps, f"endpoint audit includes read-only query {cmd}")
mutating = re.findall(
    r"(?im)^\s*(?:Set|New|Remove|Enable|Disable|Start|Stop|Restart|Add|Clear)-[A-Za-z][\w-]*",
    ps,
)
require(not mutating, "endpoint audit has no obvious state-changing PowerShell cmdlets")
require('$ErrorActionPreference = "SilentlyContinue"' not in ps,
        "endpoint audit does not globally suppress query errors")
dangerous = ("Invoke-Expression", "DownloadString", "Start-Process", "Set-ExecutionPolicy", "FromBase64String")
require(not any(token.lower() in ps.lower() for token in dangerous),
        "endpoint audit contains no dynamic execution or download indicators")

# 4-5. Cloud and secure software: these are review templates, not deployed systems.
cloud = read("projects/04-cloud-security/implementation/cloud-configuration-review.md")
sdlc = read("projects/05-secure-software-engineering/implementation/local-security-checklist.md")
require("Not run" in cloud and "Never include access tokens" in cloud,
        "cloud review remains explicitly unexecuted and warns against secret disclosure")
require("Use synthetic test data only" in sdlc and "Do not claim the application is secure merely" in sdlc,
        "secure software checklist requires synthetic data and evidence-based claims")

if errors:
    print("\nValidation summary: FAILED")
    for error in errors:
        print(error)
    sys.exit(1)

print("\nValidation summary: PASS")
print("Scope: static repository artifact checks only; no live system or application testing.")
