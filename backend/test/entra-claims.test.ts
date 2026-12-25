import test from "node:test";
import assert from "node:assert/strict";
import { assertEntraTokenClaims } from "../src/auth/entra-claims.js";

const tenantId = "11111111-2222-4333-8444-555555555555";

test("accepts v2 tokens for the configured Entra tenant", () => {
  assert.doesNotThrow(() => assertEntraTokenClaims({ tid: tenantId, ver: "2.0" }, tenantId));
});
test("rejects a token from another tenant", () => {
  assert.throws(() => assertEntraTokenClaims({ tid: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", ver: "2.0" }, tenantId), /tenant does not match/);
});
test("rejects v1 tokens", () => {
  assert.throws(() => assertEntraTokenClaims({ tid: tenantId, ver: "1.0" }, tenantId), /v2 access tokens/);
});
test("rejects missing tenant or version claims", () => {
  assert.throws(() => assertEntraTokenClaims({}, tenantId));
  assert.throws(() => assertEntraTokenClaims({ tid: tenantId }, tenantId));
});
