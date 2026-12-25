import { access } from "node:fs/promises";
import { constants } from "node:fs";

const placeholder = /(example\\.invalid|example\\.com|replace_with|changeme|your[-_ ]?(domain|host|tenant|client)|localhost|127\\.0\\.0\\.1)/i;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function validate(env) {
  const errors = [];
  const required = [
    "DATABASE_URL", "ENTRA_TENANT_ID", "ENTRA_SPA_CLIENT_ID",
    "OIDC_ISSUER", "OIDC_AUDIENCE", "OIDC_JWKS_URL", "CORS_ORIGIN"
  ];
  for (const key of required) {
    if (typeof env[key] !== "string" || !env[key].trim()) errors.push(`${key} is required`);
    else if (placeholder.test(env[key])) errors.push(`${key} contains a placeholder or local-only value`);
  }

  for (const key of ["ENTRA_TENANT_ID", "ENTRA_SPA_CLIENT_ID", "OIDC_AUDIENCE"]) {
    if (env[key] && !uuid.test(env[key])) errors.push(`${key} must be a valid GUID`);
  }

  if (env.NODE_ENV !== "production") errors.push("NODE_ENV must be production");
  if (env.HOST !== "0.0.0.0") errors.push("HOST must be 0.0.0.0 in the container runtime");
  const port = Number(env.PORT);
  if (!Number.isInteger(port) || port < 1 || port > 65535) errors.push("PORT must be an integer from 1 to 65535");

  if (env.DATABASE_URL) {
    try {
      const db = new URL(env.DATABASE_URL);
      if (!["postgres:", "postgresql:"].includes(db.protocol)) errors.push("DATABASE_URL must use PostgreSQL");
      if (!db.hostname) errors.push("DATABASE_URL must include a database host");
      if (db.searchParams.get("sslmode") !== "verify-full") errors.push("DATABASE_URL must set sslmode=verify-full");
      if (!db.pathname || db.pathname === "/") errors.push("DATABASE_URL must include a database name");
    } catch { errors.push("DATABASE_URL must be a valid PostgreSQL URL"); }
  }

  for (const key of ["OIDC_ISSUER", "OIDC_JWKS_URL", "CORS_ORIGIN"]) {
    if (!env[key]) continue;
    try {
      const url = new URL(env[key]);
      if (url.protocol !== "https:") errors.push(`${key} must use HTTPS`);
      if (key === "CORS_ORIGIN" && (url.pathname !== "/" || url.search || url.hash || url.username || url.password)) {
        errors.push("CORS_ORIGIN must be an HTTPS origin only, without credentials, path, query, or fragment");
      }
    } catch { errors.push(`${key} must be a valid URL`); }
  }

  if (env.ENTRA_TENANT_ID && uuid.test(env.ENTRA_TENANT_ID)) {
    const expectedIssuer = `https://login.microsoftonline.com/${env.ENTRA_TENANT_ID}/v2.0`;
    const expectedJwks = `https://login.microsoftonline.com/${env.ENTRA_TENANT_ID}/discovery/v2.0/keys`;
    // Compare the original strings, matching backend/src/config.ts exactly.
    // URL.href normalizes :443, dot segments and trailing slashes differently.
    if (env.OIDC_ISSUER && env.OIDC_ISSUER !== expectedIssuer && env.OIDC_ISSUER !== expectedIssuer + "/") {
      errors.push("OIDC_ISSUER must exactly match the configured Microsoft Entra tenant v2 issuer");
    }
    if (env.OIDC_JWKS_URL && env.OIDC_JWKS_URL !== expectedJwks) {
      errors.push("OIDC_JWKS_URL must exactly match the configured Microsoft Entra tenant v2 JWKS endpoint");
    }
  }

  return errors;
}

if (process.argv.includes("--self-test")) {
  const valid = {
    NODE_ENV: "production", HOST: "0.0.0.0", PORT: "3001",
    DATABASE_URL: "postgresql://app_user:synthetic-password@db.company.net:5432/assessment?sslmode=verify-full",
    ENTRA_TENANT_ID: "11111111-1111-4111-8111-111111111111",
    ENTRA_SPA_CLIENT_ID: "22222222-2222-4222-8222-222222222222",
    OIDC_ISSUER: "https://login.microsoftonline.com/11111111-1111-4111-8111-111111111111/v2.0",
    OIDC_AUDIENCE: "33333333-3333-4333-8333-333333333333",
    OIDC_JWKS_URL: "https://login.microsoftonline.com/11111111-1111-4111-8111-111111111111/discovery/v2.0/keys",
    CORS_ORIGIN: "https://portal.company.net"
  };
  if (validate(valid).length) throw new Error("Production preflight positive self-test failed");

  const invalidCases = [
    { ...valid, DATABASE_URL: "postgresql://localhost/db" },
    { ...valid, OIDC_ISSUER: "http://login.microsoftonline.com/11111111-1111-4111-8111-111111111111/v2.0" },
    { ...valid, CORS_ORIGIN: "https://portal.company.net/path" },
    { ...valid, ENTRA_TENANT_ID: "not-a-guid" },
    { ...valid, ENTRA_SPA_CLIENT_ID: "your-client-id" },
    { ...valid, OIDC_AUDIENCE: "api://assessment-api" },
    { ...valid, OIDC_ISSUER: "https://login.microsoftonline.com:443/11111111-1111-4111-8111-111111111111/v2.0" },
    { ...valid, OIDC_JWKS_URL: "https://login.microsoftonline.com:443/11111111-1111-4111-8111-111111111111/discovery/v2.0/keys" },
    { ...valid, OIDC_ISSUER: "https://login.microsoftonline.com/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/v2.0" },
    { ...valid, OIDC_JWKS_URL: "https://keys.company.net/jwks.json" },
    { ...valid, DATABASE_URL: "postgresql://app@127.0.0.1:5432/assessment?sslmode=verify-full" }
  ];
  for (const candidate of invalidCases) {
    if (validate(candidate).length === 0) throw new Error("Production preflight negative self-test failed");
  }
  console.log("Production deployment preflight self-tests passed (positive and negative Entra, database, and origin cases).");
} else {
  const errors = validate(process.env);
  if (errors.length) {
    console.error("Production deployment preflight failed:");
    for (const error of errors) console.error(`- ${error}`);
    process.exit(1);
  }
  if (process.env.PDF_FONT_PATH) {
    try { await access(process.env.PDF_FONT_PATH, constants.R_OK); }
    catch { console.error("PDF_FONT_PATH is configured but the font file is not readable."); process.exit(1); }
  }
  console.log("Production environment shape is valid. This does not test connectivity, identity-provider behavior, migrations, or security controls.");
}
