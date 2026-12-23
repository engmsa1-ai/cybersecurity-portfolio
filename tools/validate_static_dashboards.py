#!/usr/bin/env python3
"""Static quality checks for the portfolio's synthetic HTML review dashboards.

This checks document metadata and explicit synthetic-data disclosures. It does not
execute JavaScript, test browser behavior, or validate a live security system.
"""
from html.parser import HTMLParser
from pathlib import Path
import sys

DASHBOARDS = (
    Path("projects/02-soc-monitoring-wazuh/implementation/soc-event-review-dashboard.html"),
    Path("projects/03-endpoint-security/implementation/endpoint-baseline-review-dashboard.html"),
    Path("docs/portfolio-dashboard.html"),
    Path("docs/cybersecurity-assessment-portal.html"),
    Path("docs/security-control-assessment-dashboard.html"),
)


class DashboardInspector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.lang = None
        self.title_parts = []
        self.h1_parts = []
        self.visible_text = []
        self.in_title = False
        self.in_h1 = False
        self.viewport = False
        self.doctype_seen = False
        self.script_count = 0

    def handle_decl(self, decl):
        if decl.lower().startswith("doctype html"):
            self.doctype_seen = True

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "html":
            self.lang = attrs.get("lang")
        elif tag == "meta" and attrs.get("name", "").lower() == "viewport":
            self.viewport = bool(attrs.get("content"))
        elif tag == "title":
            self.in_title = True
        elif tag == "h1":
            self.in_h1 = True
        elif tag == "script":
            self.script_count += 1

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
        elif tag == "h1":
            self.in_h1 = False

    def handle_data(self, data):
        text = " ".join(data.split())
        if not text:
            return
        self.visible_text.append(text)
        if self.in_title:
            self.title_parts.append(text)
        if self.in_h1:
            self.h1_parts.append(text)


def inspect(path):
    if not path.is_file():
        raise ValueError(f"missing dashboard: {path}")
    source = path.read_text(encoding="utf-8")
    parser = DashboardInspector()
    parser.feed(source)
    parser.close()
    text = " ".join(parser.visible_text).lower()
    checks = {
        "HTML5 doctype": parser.doctype_seen,
        "html language declared": bool(parser.lang),
        "page title present": bool(" ".join(parser.title_parts).strip()),
        "viewport metadata present": parser.viewport,
        "main heading present": bool(" ".join(parser.h1_parts).strip()),
        "synthetic/training disclosure present": any(
            phrase in text for phrase in ("synthetic", "training data only", "fictional")
        ),
        "script block present": parser.script_count > 0,
    }
    failed = [name for name, passed in checks.items() if not passed]
    for name, passed in checks.items():
        print(f"{'PASS' if passed else 'FAIL'}: {path}: {name}")
    if failed:
        raise ValueError(f"{path}: {len(failed)} static check(s) failed")


def main():
    try:
        for dashboard in DASHBOARDS:
            inspect(dashboard)
    except (OSError, ValueError) as exc:
        print(f"Dashboard validation failed: {exc}", file=sys.stderr)
        return 1
    print("Static dashboard checks passed. Browser interaction and runtime behavior were not tested.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
