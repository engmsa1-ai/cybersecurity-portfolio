import { createRemoteJWKSet, jwtVerify } from "jose";
import { config } from "../config.js";
import { assertEntraTokenClaims } from "./entra-claims.js";

const jwks = createRemoteJWKSet(new URL(config.OIDC_JWKS_URL));

export interface Principal {
  issuer: string;
  subject: string;
  tenantId: string;
  email?: string;
  name?: string;
}

export async function verifyAccessToken(token: string): Promise<Principal> {
  const { payload } = await jwtVerify(token, jwks, {
    issuer: config.OIDC_ISSUER.replace(/\/$/, ""),
    audience: config.OIDC_AUDIENCE,
    algorithms: ["RS256"]
  });
  assertEntraTokenClaims(
    payload,
    config.ENTRA_TENANT_ID,
    config.ENTRA_SPA_CLIENT_ID,
    config.OIDC_REQUIRED_SCOPE
  );
  const subject = payload.sub;
  const issuer = payload.iss;
  if (!subject || !issuer) throw new Error("Required identity claims are missing");
  return {
    issuer, subject, tenantId: config.ENTRA_TENANT_ID,
    ...(typeof payload.email === "string" ? { email: payload.email } : {}),
    ...(typeof payload.name === "string" ? { name: payload.name } : {})
  };
}
