import test from "node:test";
import assert from "node:assert/strict";
import { wouldRemoveLastActiveAdministrator } from "../src/auth/membership-policy.js";

test("blocks demotion of the final active tenant administrator", () => {
  assert.equal(wouldRemoveLastActiveAdministrator({
    currentRole: "tenant_administrator",
    currentStatus: "active",
    nextRole: "assessor",
    nextStatus: "active",
    otherActiveAdministratorCount: 0
  }), true);
});

test("blocks suspension or revocation of the final active tenant administrator", () => {
  for (const nextStatus of ["suspended", "revoked"] as const) {
    assert.equal(wouldRemoveLastActiveAdministrator({
      currentRole: "tenant_administrator",
      currentStatus: "active",
      nextRole: "tenant_administrator",
      nextStatus,
      otherActiveAdministratorCount: 0
    }), true, nextStatus);
  }
});

test("allows removing an administrator when another active administrator remains", () => {
  assert.equal(wouldRemoveLastActiveAdministrator({
    currentRole: "tenant_administrator",
    currentStatus: "active",
    nextRole: "assessor",
    nextStatus: "active",
    otherActiveAdministratorCount: 1
  }), false);
});

test("does not apply final-admin protection to non-admin or already inactive memberships", () => {
  assert.equal(wouldRemoveLastActiveAdministrator({
    currentRole: "assessor",
    currentStatus: "active",
    nextRole: "reviewer",
    nextStatus: "active",
    otherActiveAdministratorCount: 0
  }), false);
  assert.equal(wouldRemoveLastActiveAdministrator({
    currentRole: "tenant_administrator",
    currentStatus: "suspended",
    nextRole: "assessor",
    nextStatus: "active",
    otherActiveAdministratorCount: 0
  }), false);
});

test("allows unrelated updates that keep the administrator active", () => {
  assert.equal(wouldRemoveLastActiveAdministrator({
    currentRole: "tenant_administrator",
    currentStatus: "active",
    nextRole: "tenant_administrator",
    nextStatus: "active",
    otherActiveAdministratorCount: 0
  }), false);
});
