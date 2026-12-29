import test from "node:test";
import assert from "node:assert/strict";
import { reportRejectSchema as rejectSchema } from "../src/schemas/requests.js";

test("report rejection contract accepts a valid reason and trims whitespace", () => {
  const parsed = rejectSchema.safeParse({ reason: "  Evidence is incomplete.  " });
  assert.equal(parsed.success, true);
  if (parsed.success) assert.equal(parsed.data.reason, "Evidence is incomplete.");
});

test("report rejection contract rejects short, long, and unknown-field requests", () => {
  assert.equal(rejectSchema.safeParse({ reason: "no" }).success, false);
  assert.equal(rejectSchema.safeParse({ reason: "x".repeat(2001) }).success, false);
  assert.equal(rejectSchema.safeParse({ reason: "Evidence is incomplete.", extra: true }).success, false);
});
