import test from "node:test";
import assert from "node:assert/strict";
import { findingCreateSchema, findingUpdateSchema, remediationCreateSchema, remediationUpdateSchema } from "../src/schemas/requests.js";

test("finding create contract rejects unknown properties", () => {
  const valid = {
    title: "Unpatched service",
    description: "The service is missing a required security update.",
    severity: "high",
    likelihood: 3,
    impact: 4
  };

  assert.equal(findingCreateSchema.safeParse(valid).success, true);
  assert.equal(
    findingCreateSchema.safeParse({ ...valid, unexpected: true }).success,
    false
  );
});

test("finding create contract trims text and rejects invalid severity and ranges", () => {
  const parsed = findingCreateSchema.safeParse({
    title: "  Unpatched service  ",
    description: "  The service is missing a required security update.  ",
    severity: "high",
    likelihood: 3,
    impact: 4
  });

  assert.equal(parsed.success, true);
  if (parsed.success) {
    assert.equal(parsed.data.title, "Unpatched service");
    assert.equal(parsed.data.description, "The service is missing a required security update.");
  }

  assert.equal(
    findingCreateSchema.safeParse({
      title: "x",
      description: "too short",
      severity: "urgent",
      likelihood: 6,
      impact: 0
    }).success,
    false
  );
});

test("remediation create contract rejects unknown properties", () => {
  const valid = {
    description: "Rotate the affected credentials.",
    dueDate: "2027-12-31"
  };

  assert.equal(remediationCreateSchema.safeParse(valid).success, true);
  assert.equal(
    remediationCreateSchema.safeParse({ ...valid, unexpected: true }).success,
    false
  );
});

test("remediation create contract accepts date-only values and rejects malformed dates", () => {
  assert.equal(
    remediationCreateSchema.safeParse({
      description: "Rotate the affected credentials.",
      dueDate: "2027-12-31"
    }).success,
    true
  );

  assert.equal(
    remediationCreateSchema.safeParse({
      description: "Rotate the affected credentials.",
      dueDate: "2027-02-30"
    }).success,
    false
  );
  assert.equal(
    remediationCreateSchema.safeParse({
      description: "Rotate the affected credentials.",
      dueDate: "2027-12-31T10:30:00Z"
    }).success,
    false
  );
});

test("finding update contract requires at least one recognized field", () => {
  assert.equal(findingUpdateSchema.safeParse({ status: "resolved" }).success, true);
  assert.equal(findingUpdateSchema.safeParse({}).success, false);
  assert.equal(findingUpdateSchema.safeParse({ status: "unknown" }).success, false);
  assert.equal(findingUpdateSchema.safeParse({ ownerUserId: "not-a-uuid" }).success, false);
  assert.equal(findingUpdateSchema.safeParse({ status: "resolved", unexpected: true }).success, false);
});

test("remediation update contract matches supported Rust status and partial-update rules", () => {
  assert.equal(remediationUpdateSchema.safeParse({ status: "in_progress" }).success, true);
  assert.equal(remediationUpdateSchema.safeParse({ dueDate: "2027-12-31" }).success, true);
  assert.equal(remediationUpdateSchema.safeParse({}).success, false);
  assert.equal(remediationUpdateSchema.safeParse({ status: "done" }).success, false);
  assert.equal(remediationUpdateSchema.safeParse({ dueDate: "2027-02-30" }).success, false);
  assert.equal(remediationUpdateSchema.safeParse({ ownerUserId: "not-a-uuid" }).success, false);
  assert.equal(remediationUpdateSchema.safeParse({ status: "completed", extra: true }).success, false);
});

test("optional finding and remediation fields reject explicit null", () => {
  const finding = {
    title: "Unpatched service",
    description: "The service is missing a required security update.",
    severity: "high"
  };
  assert.equal(findingCreateSchema.safeParse({ ...finding, likelihood: null }).success, false);
  assert.equal(findingCreateSchema.safeParse({ ...finding, ownerUserId: null }).success, false);
  assert.equal(findingUpdateSchema.safeParse({ status: "resolved", ownerUserId: null }).success, false);

  const remediation = { description: "Rotate the affected credentials." };
  assert.equal(remediationCreateSchema.safeParse({ ...remediation, dueDate: null }).success, false);
  assert.equal(remediationUpdateSchema.safeParse({ status: "in_progress", ownerUserId: null }).success, false);
});
