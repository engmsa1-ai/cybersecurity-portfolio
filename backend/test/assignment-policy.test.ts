import test from "node:test";
import assert from "node:assert/strict";
import {
  canGrantAssignmentRole,
  canManageAssignments,
  type AssignmentRole,
  type TenantRole
} from "../src/auth/assignment-policy.js";

const assignmentRoles: AssignmentRole[] = [
  "engagement_manager",
  "assessor",
  "reviewer",
  "client_viewer"
];

test("tenant administrators can manage assignments and grant every supported engagement role", () => {
  const actor = { role: "tenant_administrator" satisfies TenantRole };
  assert.equal(canManageAssignments(actor), true);
  for (const targetRole of assignmentRoles) {
    assert.equal(canGrantAssignmentRole(actor, targetRole), true, targetRole);
  }
});

test("engagement managers can manage assignments but cannot delegate elevated manager/reviewer roles", () => {
  const actor = { role: "engagement_manager" satisfies TenantRole };
  assert.equal(canManageAssignments(actor), true);
  assert.equal(canGrantAssignmentRole(actor, "assessor"), true);
  assert.equal(canGrantAssignmentRole(actor, "client_viewer"), true);
  assert.equal(canGrantAssignmentRole(actor, "engagement_manager"), false);
  assert.equal(canGrantAssignmentRole(actor, "reviewer"), false);
});

test("assessors, reviewers, client viewers, and unknown roles cannot manage assignments", () => {
  const deniedRoles: string[] = ["assessor", "reviewer", "client_viewer", "unknown", ""];
  for (const role of deniedRoles) {
    const actor = { role };
    assert.equal(canManageAssignments(actor), false, role);
    for (const targetRole of assignmentRoles) {
      assert.equal(canGrantAssignmentRole(actor, targetRole), false, `${role} -> ${targetRole}`);
    }
  }
});
