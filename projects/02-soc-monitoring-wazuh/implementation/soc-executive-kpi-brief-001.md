# SOC Executive KPI Brief — Synthetic Exercise 001

**Project:** 02 — SOC Monitoring (Wazuh)  
**Dataset:** `SOC-SYNTH-001`  
**Review date:** 2026-12-23  
**Classification:** Synthetic training exercise only  
**Runtime evidence:** None — no SIEM/Wazuh instance was queried or tested.

## Executive summary

This brief translates the ten authored fixture events into a small management-oriented review. The figures below describe the dataset's expected labels and composition; they are not measured security operations performance, real alert volumes, or evidence of a deployed SOC.

## Dataset indicators

| Indicator | Value | Interpretation |
|---|---:|---|
| Synthetic event records | 10 | Total records in the fixture |
| Expected alert-labelled records | 4 | Three repeated-failure records and one disabled-account record |
| Expected no-alert records | 6 | Normal activity and negative-control examples |
| Expected alert-labelled share | 40% | Fixture composition only; not a production alert rate |
| Fictional agents represented | 2 | LAB-WIN-01 and LAB-WIN-02 |
| Distinct fictional account aliases | 6 | analyst.a, system, test.user, former.user, admin.test, typo.user |
| Expected analyst review cases | 2 | One repeated-failure correlation case and one disabled-account case |
| Event time span | 2 hours 30 minutes | From 08:00 to 10:30 UTC in the authored fixture |

## Expected disposition breakdown

| Expected disposition | Records | Share |
|---|---:|---:|
| Alert | 4 | 40% |
| No alert | 6 | 60% |
| Total | 10 | 100% |

## Expected severity breakdown

| Expected severity | Records |
|---|---:|
| Informational | 6 |
| Low | 3 |
| Medium | 1 |
| Total | 10 |

Severity labels are record-level labels and sum to the ten records in this fixture.

## Detection scenarios for management review

| Scenario | Related events | Expected handling | Priority |
|---|---|---|---|
| Repeated authentication failures | SYN-004, SYN-005, SYN-006 | Correlate into one analyst case; do not count each event as a separate incident | Low |
| Disabled account sign-in attempt | SYN-007 | Review account lifecycle and approved change context | Medium |
| Isolated authentication failure | SYN-010 | Retain searchable context; do not alert independently | Control |
| Approved admin sign-in and change | SYN-008, SYN-009 | No alert when approval context is verified | Control |

## Management interpretation

1. The exercise tests both positive detection expectations and negative controls, which is important for avoiding noisy alerting.
2. Four alert-labelled records do not mean four incidents. The repeated-failure scenario is intended to become one correlated case.
3. No detection pass rate, false-positive rate, mean time to acknowledge, mean time to resolve, or coverage percentage can be reported because no runtime test or analyst timing was performed.
4. The synthetic labels are expected outcomes written into the fixture. They must not be represented as Wazuh output.

## KPI definitions for a future authorized SOC

| KPI | Calculation | Evidence required |
|---|---|---|
| Detection assertion pass rate | Passed assertions / executed assertions × 100 | Test run results |
| False-positive rate | Incorrect alerts on negative controls / all negative controls × 100 | Expected-vs-observed comparison |
| Missed-detection count | Expected cases not detected | Positive test-case results |
| Mean time to acknowledge (MTTA) | Total time from alert creation to acknowledgement / acknowledged alerts | Timestamped case records |
| Mean time to resolve (MTTR) | Total time from alert creation to closure / closed cases | Case lifecycle records |
| Alert-to-case ratio | Alerts / distinct analyst cases | SIEM and case-management records |

## Evidence and acceptance gate

Before publishing operational SOC KPIs, record the authorized lab scope, Wazuh manager/agent versions, fixture commit, test harness version, execution timestamp, expected and observed outcomes, reviewer, and sanitized evidence reference.

**Current acceptance state:** Documentation and synthetic fixture analysis only. Wazuh runtime validation, decoder mapping, rule loading, alert generation, case correlation, and analyst timing remain open.
