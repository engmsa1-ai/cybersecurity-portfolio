import type { JWTPayload } from "jose";

/** Enforce tenant-bound Microsoft Entra ID v2 access-token claims. */
export function assertEntraTokenClaims(payload: JWTPayload, tenantId: string): void {
  if (payload.tid !== tenantId) throw new Error("Access token tenant does not match the configured Microsoft Entra tenant.");
  if (payload.ver !== "2.0") throw new Error("Only Microsoft Entra ID v2 access tokens are accepted.");
}
