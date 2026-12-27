import { z } from "zod";

const schema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  HOST: z.string().default("127.0.0.1"),
  PORT: z.coerce.number().int().min(1).max(65535).default(3001),
  LOG_LEVEL: z.enum(["fatal", "error", "warn", "info", "debug", "trace", "silent"]).default("info"),
  DATABASE_URL: z.string().min(1),
  ENTRA_TENANT_ID: z.string().uuid(),
  ENTRA_SPA_CLIENT_ID: z.string().uuid(),
  OIDC_ISSUER: z.string().url(),
  OIDC_AUDIENCE: z.string().uuid(),
  OIDC_JWKS_URL: z.string().url(),
  OIDC_REQUIRED_SCOPE: z.literal("access_as_user").default("access_as_user"),
  CORS_ORIGIN: z.string().url(),
  PDF_FONT_PATH: z.string().min(1).optional()
});

const parsed = schema.safeParse(process.env);
if (!parsed.success) {
  throw new Error(`Invalid environment configuration: ${parsed.error.issues.map(i => i.path.join(".")).join(", ")}`);
}

const expectedIssuer = `https://login.microsoftonline.com/${parsed.data.ENTRA_TENANT_ID}/v2.0`;
const expectedJwks = `https://login.microsoftonline.com/${parsed.data.ENTRA_TENANT_ID}/discovery/v2.0/keys`;
if (parsed.data.OIDC_ISSUER.replace(/\/$/, "") !== expectedIssuer || parsed.data.OIDC_JWKS_URL !== expectedJwks) {
  throw new Error("Microsoft Entra issuer/JWKS endpoints must match the configured tenant.");
}

export const config = parsed.data;
