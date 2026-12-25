from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
required = [
    "portal/index.html",
    "portal/public/config.js",
    "portal/src/main.js",
    "portal/src/style.css",
    "portal/package.json",
    "portal/README.md",
]
errors = []
for item in required:
    if not (ROOT / item).is_file():
        errors.append(f"missing portal artifact: {item}")

main_path = ROOT / "portal/src/main.js"
if main_path.is_file():
    source = main_path.read_text(encoding="utf-8")
    for marker in [
        "response_type: \"code\"",
        "WebStorageStateStore({ store: window.sessionStorage })",
        "cfg.apiScope",
        "cfg.tenantId",
        "automaticSilentRenew: false",
        'api("/me")',
        "/control-assessments",
        "/control-definitions",
        "/evidence",
        "/reports",
        "/audit-events",
        "/members",
        "tenant_administrator",
        "openEntry(\"engagement\")",
        "openEntry(\"finding\")",
        "openEntry(\"evidence\")",
        "openEntry(\"control\")",
        "async function loadMembers()",
        "openEntry(\"remediation\"",
        "انتشار پس از راه‌اندازی آرشیو امن فعال می‌شود.",
        "x.assessor_user_id !== state.profile?.user?.id",
        "x.generated_by !== state.profile?.user?.id",
    ]:
        if marker not in source:
            errors.append(f"portal security or route marker missing: {marker}")
    if "localStorage" in source:
        errors.append("portal must not store identity tokens in localStorage")
    if "innerHTML" in source:
        errors.append("portal must render API data without innerHTML")
    if "textContent" not in source:
        errors.append("safe text rendering marker missing")

config_path = ROOT / "portal/public/config.js"
if config_path.is_file():
    config = config_path.read_text(encoding="utf-8")
    if "example.invalid" not in config or "REPLACE_WITH_" not in config:
        errors.append("portal config must remain placeholder-only in Git")
    if re.search(r"(client_secret|private_key|BEGIN [A-Z ]+PRIVATE KEY)", config, re.I):
        errors.append("private credential marker found in public portal config")

if errors:
    print("\n".join(f"FAIL: {error}" for error in errors))
    sys.exit(1)

print("PASS: portal files, OIDC PKCE, session-only token storage, safe DOM rendering, role-aware review gates, and placeholder-only config")
