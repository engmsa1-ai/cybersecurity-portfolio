# Endpoint Security — Dashboard Guide

## Artifact
- Dashboard: [endpoint-baseline-review-dashboard.html](./endpoint-baseline-review-dashboard.html)
- Dataset: [synthetic-endpoint-baseline-001.json](./synthetic-endpoint-baseline-001.json)
- Report: [endpoint-synthetic-baseline-review-001.md](./endpoint-synthetic-baseline-review-001.md)

## Purpose
The dashboard provides a browser-based, read-only view of the synthetic endpoint baseline fixture. It supports text search and status filtering and is intended for portfolio demonstration and analyst training.

## Data integrity
The dashboard's seven control rows are intentionally aligned with dataset `ENDPOINT-SYNTH-001`. The values are authored synthetic examples, not observations. In particular, the two `pass` statuses are not proof that any actual device passed a control.

## Use
Open the HTML file in a browser. No installation, endpoint connection, network request, or privileged permission is required. Use the search box or status filter to narrow the register. The page is responsive and includes print styling.

## Validation boundary
The existing CI workflow validates the JSON fixture. It does not execute browser automation or independently verify HTML rendering. A human visual review remains outstanding. No live endpoint assessment or runtime test has been performed.
