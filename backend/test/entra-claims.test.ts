import test from "node:test";
import assert from "node:assert/strict";
import { assertEntraTokenClaims } from "../src/auth/entra-claims.js";

const tenantId = "11111111-2222-4333-8444-555555555555";
const spaClientId = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const valid = { tid: tenantId, ver: "2.0", azp: spaClientId, scp: "openid profile access_as_user" };

test("accepts v2 delegated tokens for the configured tenant, SPA and API scope", () => {
  assert.doesNotThrow(() => assertEntraTokenClaims(valid, tenantId, spaClientId, "access_as_user"));
});
test("rejects a token from another tenant", () => {
  assert.throws(() => assertEntraTokenClaims({ ...valid, tid: "bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee" }, tenantId, spaClientId, "access_as_user"), /tenant does not match/);
});
test("rejects v1 tokens", () => {
  assert.throws(() => assertEntraTokenClaims({ ...valid, ver: "1.0" }, tenantId, spaClientId, "access_as_user"), /v2 access tokens/);
});
test("rejects tokens issued to another client application", () => {
  assert.throws(() => assertEntraTokenClaims({ ...valid, azp: tenantId }, tenantId, spaClientId, "access_as_user"), /approved portal SPA/);
});
test("rejects app-only tokens and tokens missing the delegated API scope", () => {
  assert.throws(() => assertEntraTokenClaims({ tid: tenantId, ver: "2.0", azp: spaClientId, roles: ["access_as_user"] }, tenantId, spaClientId, "access_as_user"), /delegated API scope/);
  assert.throws(() => assertEntraTokenClaims({ ...valid, scp: "openid profile" }, tenantId, spaClientId, "access_as_user"), /delegated API scope/);
});
test("rejects missing tenant, version, or client claims", () => {
  assert.throws(() => assertEntraTokenClaims({}, tenantId, spaClientId, "access_as_user"));
  assert.throws(() => assertEntraTokenClaims({ ...valid, azp: undefined }, tenantId, spaClientId, "access_as_user"));
});
