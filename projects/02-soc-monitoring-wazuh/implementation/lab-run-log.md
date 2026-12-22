# Wazuh SOC Lab — Execution Log

**Status:** Not installed yet — execution record opened  
**Scope:** Isolated lab; endpoints owned by the operator  
**Objective:** Deploy a single-node Wazuh environment, enroll one Windows test endpoint, and verify receipt of a benign first security event.

## Environment record

| Field | Value |
|---|---|
| Host OS | Pending operator confirmation |
| Hypervisor | Pending |
| Wazuh server OS | Pending |
| Wazuh version | Pending |
| Wazuh deployment type | Single-node lab |
| Endpoint OS | Pending |
| Endpoint agent version | Pending |
| Lab network mode | Pending |
| Date/time and timezone | Pending |

## Stage 0 — Readiness

- [ ] Confirm host has sufficient free memory, CPU, and disk.
- [ ] Confirm virtualization is enabled.
- [ ] Select a supported Linux server OS from current Wazuh documentation.
- [ ] Create an isolated VM and record its network mode and IP.
- [ ] Take a clean VM snapshot before installation.
- [ ] Keep dashboard access limited to the host or trusted lab network.
- [ ] Do not expose Wazuh ports or dashboard to the public internet.

## Stage 1 — Wazuh installation

- [ ] Follow the current official Wazuh quickstart for a single-host deployment.
- [ ] Record the exact commands and Wazuh version used.
- [ ] Confirm indexer, server, and dashboard services are healthy.
- [ ] Store generated credentials securely outside Git.
- [ ] Sign in to the dashboard from the host or trusted lab network.

**Result:** Not run.  
**Evidence:** Pending.

## Stage 2 — Windows endpoint enrollment

- [ ] Select an owned Windows test endpoint.
- [ ] Install the Wazuh agent using the current official Windows deployment guide.
- [ ] Configure the manager address using the private lab IP.
- [ ] Start the agent and verify it appears as active in the dashboard.
- [ ] Record agent version and endpoint OS build.
- [ ] Do not publish agent keys, passwords, or sensitive endpoint identifiers.

**Result:** Not run.  
**Evidence:** Pending.

## Stage 3 — First benign event

- [ ] Confirm the endpoint agent is active.
- [ ] Generate a benign event on the test endpoint, such as a normal Windows logon/logoff or a controlled test file change in a designated lab folder.
- [ ] Search the Wazuh dashboard for the corresponding endpoint event.
- [ ] Record the event timestamp, rule description/ID, agent status, and sanitized screenshot.
- [ ] Confirm timestamps and timezone are understood.
- [ ] Do not claim detection until the event is visible and evidence is saved.

**Result:** Not run.  
**Evidence:** Pending.

## Evidence register

| Evidence ID | Description | Timestamp | Sanitized | Repository path |
|---|---|---|---|---|
| SOC-001 | Wazuh services healthy | Pending | Pending | Pending |
| SOC-002 | Windows agent active | Pending | Pending | Pending |
| SOC-003 | First benign event visible in dashboard | Pending | Pending | Pending |

## Troubleshooting notes

Record symptoms, exact error text, relevant service state, and corrective action. Redact credentials, tokens, public IPs, and personal identifiers before sharing logs.

## Completion gate

The first milestone is achieved only when:
1. The Wazuh single-node services are healthy.
2. The Windows test agent is active.
3. A benign event from that endpoint is visible in the Wazuh dashboard.
4. Sanitized evidence and versions are recorded.

Until then, status remains **Not installed / In progress**. No deployment or detection success is claimed by this template.
