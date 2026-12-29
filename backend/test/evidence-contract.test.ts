import test from "node:test";
import assert from "node:assert/strict";
import { evidenceCreateSchema, isAllowedEvidenceMediaType } from "../src/schemas/requests.js";

const validEvidence = {
  evidenceType: "configuration",
  filename: "network-config.json",
  mediaType: "application/json",
  byteSize: 4096,
  controlAssessmentId: "11111111-2222-4333-8444-555555555555",
  retentionUntil: "2027-12-31T23:59:59Z"
};

test("evidence create contract accepts valid metadata and defaults sensitivity", () => {
  const parsed = evidenceCreateSchema.safeParse(validEvidence);
  assert.equal(parsed.success, true);
  if (parsed.success) {
    assert.equal(parsed.data.sensitivity, "confidential");
    assert.equal(parsed.data.filename, "network-config.json");
  }
});

test("evidence create contract rejects unknown fields and invalid evidence types", () => {
  assert.equal(
    evidenceCreateSchema.safeParse({ ...validEvidence, extra: "unexpected" }).success,
    false
  );
  assert.equal(
    evidenceCreateSchema.safeParse({ ...validEvidence, evidenceType: "executable" }).success,
    false
  );
});

test("evidence create contract rejects unsafe filenames and invalid sizes", () => {
  for (const filename of ["../secret.txt", "folder\\file.txt", "bad\u0000name.txt", ""]) {
    assert.equal(evidenceCreateSchema.safeParse({ ...validEvidence, filename }).success, false, filename);
  }
  assert.equal(evidenceCreateSchema.safeParse({ ...validEvidence, byteSize: 0 }).success, false);
  assert.equal(evidenceCreateSchema.safeParse({ ...validEvidence, byteSize: 25_000_001 }).success, false);
});

test("evidence create contract requires offset-aware retention timestamps", () => {
  assert.equal(
    evidenceCreateSchema.safeParse({ ...validEvidence, retentionUntil: "2027-12-31T23:59:59" }).success,
    false
  );
  assert.equal(
    evidenceCreateSchema.safeParse({ ...validEvidence, retentionUntil: "not-a-date" }).success,
    false
  );
});

test("evidence media-type allowlist is case-insensitive and rejects unapproved types", () => {
  assert.equal(isAllowedEvidenceMediaType("Application/JSON"), true);
  assert.equal(isAllowedEvidenceMediaType("image/webp"), true);
  assert.equal(isAllowedEvidenceMediaType("application/x-msdownload"), false);
  assert.equal(isAllowedEvidenceMediaType("text/html"), false);
});

test("optional evidence fields reject explicit null while omitted fields use defaults", () => {
  assert.equal(evidenceCreateSchema.safeParse({ ...validEvidence, controlAssessmentId: null }).success, false);
  assert.equal(evidenceCreateSchema.safeParse({ ...validEvidence, sensitivity: null }).success, false);
  assert.equal(evidenceCreateSchema.safeParse({ ...validEvidence, retentionUntil: null }).success, false);

  const { controlAssessmentId: _controlAssessmentId, retentionUntil: _retentionUntil, ...withoutOptionalFields } = validEvidence;
  const parsed = evidenceCreateSchema.safeParse(withoutOptionalFields);
  assert.equal(parsed.success, true);
  if (parsed.success) assert.equal(parsed.data.sensitivity, "confidential");
});
