import { createRemoteJWKSet, jwtVerify, type JWTPayload } from "jose";
import { config } from "../config.js";

const jwks = createRemoteJWKSet(new URL(config.OIDC_JWKS_URL));

export interface Principal {
  issuer: string;
  subject: string;
  email?: string;
  name?: string;
}

export async function verifyAccessToken(token: string): Promise<Principal> {
  const { payload } = await jwtVerify(token, jwks, {
    issuer: config.OIDC_ISSUER,
    audience: config.OIDC_AUDIENCE,
    algorithms: ["RS256", "ES256"]
  });

  const subject = payload.sub;
  const issuer = payload.iss;
  if (!subject || !issuer) throw new Error("Required identity claims are missing");

  return {
    issuer,
    subject,
    ...(typeof payload.email === "string" ? { email: payload.email } : {}),
    ...(typeof payload.name === "string" ? { name: payload.name } : {})
  };
}
