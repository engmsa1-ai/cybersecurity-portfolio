# Cybersecurity Risk Assessment Framework

**Version:** 1.0  
**Review date:** 2026-12-23  
**Use:** Defensive, evidence-led risk assessment for an organization or authorized engagement  
**Status:** Framework and templates; no client or production risk assessment has been performed.

## 1. Purpose and boundaries

This framework provides a repeatable method to identify, score, treat, and monitor cybersecurity risks across network, SOC, endpoint, cloud, and software environments. It is a working assessment method, not a certification, compliance attestation, penetration test, or guarantee of security.

Use it only for assets owned by the organization or explicitly included in written assessment authorization. Do not collect secrets or unnecessary personal data. Public examples must use fictional aliases and sanitized evidence references.

## 2. Assessment workflow

1. **Authorize and scope:** record sponsor, assessment owner, written authorization, systems in scope, exclusions, dates, and emergency contacts.
2. **Inventory assets and services:** identify business service, owner, data classification, dependencies, and criticality.
3. **Identify risk scenarios:** express each risk as a plausible event, its cause, and business consequence.
4. **Record existing controls:** distinguish implemented controls from planned controls; attach evidence references and dates.
5. **Score inherent risk:** estimate likelihood and impact before considering controls.
6. **Assess control effectiveness:** record design and operating evidence; do not award risk reduction for undocumented or untested controls.
7. **Score residual risk:** estimate likelihood and impact after verified controls.
8. **Select treatment:** mitigate, avoid, transfer/share, or formally accept within delegated authority.
9. **Assign accountability:** name a role owner, target date, decision authority, and review date.
10. **Monitor and close:** validate treatment evidence, reassess residual risk, record approval, and preserve an audit trail.

## 3. Five-point scoring model

### Likelihood

| Score | Label | General interpretation |
|---:|---|---|
| 1 | Rare | Exceptional circumstances; no known applicable exposure |
| 2 | Unlikely | Could occur, but not expected in normal conditions |
| 3 | Possible | Credible scenario with some exposure or precedent |
| 4 | Likely | Repeated exposure or conditions make occurrence probable |
| 5 | Almost certain | Expected frequently or already recurring |

### Impact

Assess business impact across confidentiality, integrity, availability, safety, legal/regulatory obligations, financial loss, and reputation. Use the highest credible material impact unless the organization has an approved alternative method.

| Score | Label | General interpretation |
|---:|---|---|
| 1 | Insignificant | Negligible disruption or loss; handled routinely |
| 2 | Minor | Limited, short-lived impact within a team |
| 3 | Moderate | Material service or business-process disruption |
| 4 | Major | Significant outage, data impact, or external obligations |
| 5 | Severe | Critical service disruption, extensive data impact, or severe organizational consequences |

### Calculation and bands

- **Risk score = Likelihood × Impact** (range 1–25).
- 1–4: Low.
- 5–9: Moderate.
- 10–16: High.
- 17–25: Critical.

These bands are a configurable working convention, not a universal regulatory scale. The organization must approve its own appetite, thresholds, and escalation rules.

Score inherent and residual risk separately. Never reduce a score merely because a control is planned. Residual scores require evidence that controls are suitably designed and operating. Where evidence is missing, mark the control status as unknown and explain the uncertainty.

## 4. Risk statement format

Use:

> Because **[cause or condition]**, **[threat event]** may affect **[asset or service]**, resulting in **[business consequence]**.

Avoid vague statements such as “the system is insecure” or unsupported claims such as “the organization is vulnerable to all attacks.”

## 5. Control and evidence quality

| Evidence state | Meaning | Scoring treatment |
|---|---|---|
| Verified | Current, relevant evidence reviewed and test/operation confirmed | May inform residual likelihood/impact |
| Partially verified | Some evidence exists, but coverage or operation is incomplete | Document uncertainty; avoid overstating reduction |
| Not verified | Evidence missing, stale, or not inspected | Do not assume the control reduces risk |
| Not applicable | Reason documented and approved | Exclude only with rationale |

Evidence records should include reference ID, source, collection date, reviewer, scope, result, and storage classification. Do not put passwords, tokens, private keys, or raw sensitive logs in the register.

## 6. Treatment and escalation

- **Mitigate:** implement additional safeguards or reduce exposure.
- **Avoid:** discontinue or redesign the activity that creates the risk.
- **Transfer/share:** allocate defined portions through insurance or contractual arrangements; accountability is not eliminated.
- **Accept:** document rationale, residual score, expiry/review date, and approval by the authorized risk owner.

Suggested default governance (must be approved locally):
- Low: managed by the service owner and reviewed periodically.
- Moderate: documented treatment or acceptance by the accountable manager.
- High: management escalation and tracked treatment plan.
- Critical: immediate escalation to the designated executive/risk authority; do not proceed without explicit authorized decision.

## 7. Required register fields

At minimum record: risk ID, date, scope/asset alias, risk statement, category, business impact, inherent likelihood/impact/score/band, existing controls, evidence state, residual likelihood/impact/score/band, treatment, accountable role, target date, approval, review date, and status.

The accompanying CSV template is blank. The JSON example is explicitly synthetic and exists only to demonstrate validation of score arithmetic and status fields.

## 8. Reporting and metrics

Useful management views:
- Count of open risks by residual band.
- High/Critical risks past target date.
- Risks without an accountable owner.
- Risks accepted beyond their review date.
- Treatment actions completed with verified evidence.
- Change in residual score between review periods.

Do not report risk reduction as achieved until evidence confirms the treatment. Do not compare scores across organizations unless their scoring criteria and scope are aligned.

## 9. Limitations and approval gate

A risk score is a structured judgement, not an objective probability. Assessors must record assumptions, uncertainty, evidence gaps, and dissenting views. Legal, regulatory, safety, and contractual requirements may impose mandatory controls regardless of a numeric score.

Before using this framework for a real organization, obtain written authorization, agree the scoring thresholds and risk appetite, confirm data handling requirements, and have the accountable risk owner approve the method.
