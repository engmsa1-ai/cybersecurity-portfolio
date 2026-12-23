# Assessment Evidence Register — Operating Guide

## Purpose
This register tracks evidence used to support a defensive cybersecurity assessment. It is designed to preserve traceability between an assessment, a control, an asset alias, and the conclusion drawn.

## Rules
1. Obtain written authorization and define scope before collecting any evidence.
2. Use asset aliases in the register. Do not place passwords, access tokens, personal data, customer records, private keys, or confidential configuration content in this public repository.
3. Record provenance: who supplied the evidence, when it was collected, and how it was reviewed.
4. Record an integrity reference only when a real, approved evidence-handling process produced it. Never invent hashes, ticket numbers, screenshots, or source references.
5. Mark evidence as Unverified until a qualified reviewer checks authenticity, relevance, completeness, and date.
6. Redact sensitive information before evidence is shared. Keep original evidence in an approved restricted repository, not in this public GitHub project.
7. Document limitations, sampling, time window, and any assumptions that affect conclusions.
8. Apply the organization's retention and deletion policy; do not retain evidence indefinitely by default.

## Field definitions

| Field | Meaning |
|---|---|
| evidence_id | Unique evidence record identifier |
| assessment_id | Assessment/work order identifier |
| control_id | Control or requirement being assessed |
| asset_alias | Non-identifying asset label |
| evidence_type | Configuration review, policy, interview, log sample, test result, or other |
| description | Brief statement of what the evidence is intended to demonstrate |
| source_owner | Team or role responsible for the source |
| collected_at_utc | Collection timestamp in UTC |
| reviewed_by / reviewed_at_utc | Reviewer and review timestamp |
| integrity_reference | Approved checksum or evidence-store reference; never fabricate |
| sensitivity | Classification under the organization's policy |
| redaction_status | Whether redaction is required/completed/not applicable |
| verification_status | Unverified, Verified, Rejected, or Needs-follow-up |
| limitations | Gaps, sample size, time window, or caveats |
| retention_until | Approved retention deadline |

## Evidence review checklist
- [ ] Authorization and scope cover this evidence source.
- [ ] Source and collection time are identifiable.
- [ ] Evidence is relevant to the stated control.
- [ ] Evidence is current enough for the assessment.
- [ ] Sensitive content is stored only in an approved restricted location.
- [ ] Redaction has been reviewed before sharing.
- [ ] Limitations are reflected in the assessment finding.
- [ ] Reviewer decision and follow-up are recorded.

## Status boundary
The included CSV is a blank working template with one clearly fictional example row. It is not evidence of a real assessment, system, control, or customer environment.
