import type { JWTPayload } from "jose";

/** Enforce tenant-bound, SPA-originated delegated Microsoft Entra ID v2 tokens. */
export function assertEntraTokenClaims(
  payload: JWTPayload,
  tenantId: string,
  spaClientId: string,
  requiredScope: string
): void {
  if (payload.tid !== tenantId) throw new Error("Access token tenant does not match the configured Microsoft Entra tenant.");
  if (payload.ver !== "2.0") throw new Error("Only Microsoft Entra ID v2 access tokens are accepted.");
  if (payload.azp !== spaClientId) throw new Error("Access token was not issued to the approved portal SPA.");
  if (typeof payload.scp !== "string" || !payload.scp.split(" ").includes(requiredScope)) {
    throw new Error("Required delegated API scope is missing; app-only tokens are not accepted.");
  }
}
