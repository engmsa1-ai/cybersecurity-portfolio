import { access } from "node:fs/promises";
import { constants } from "node:fs";

const placeholder = /(example\.invalid|example\.com|replace_with|changeme|your[-_ ]?(domain|host|tenant|client)|localhost|127\.0\.0\.1)/i;

function validate(env) {
  const errors = [];
  const required = ["DATABASE_URL", "OIDC_ISSUER", "OIDC_AUDIENCE", "OIDC_JWKS_URL", "CORS_ORIGIN"];
  for (const key of required) {
    if (typeof env[key] !== "string" || !env[key].trim()) errors.push(`${key} is required`);
    else if (placeholder.test(env[key])) errors.push(`${key} contains a placeholder or local-only value`);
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
      if (key === "CORS_ORIGIN" && (url.pathname !== "/" || url.search || url.hash)) errors.push("CORS_ORIGIN must be an origin only, without path, query, or fragment");
    } catch { errors.push(`${key} must be a valid URL`); }
  }
  if (env.OIDC_AUDIENCE && env.OIDC_AUDIENCE.length > 256) errors.push("OIDC_AUDIENCE must be 256 characters or fewer");
  return errors;
}

if (process.argv.includes("--self-test")) {
  const valid = {
    NODE_ENV: "production", HOST: "0.0.0.0", PORT: "3001",
    DATABASE_URL: "postgresql://app_user:example-password@db.prod.example.net:5432/assessment?sslmode=verify-full",
    OIDC_ISSUER: "https://login.identity-provider.net/tenant",
    OIDC_AUDIENCE: "global-line-assessment-api",
    OIDC_JWKS_URL: "https://login.identity-provider.net/tenant/.well-known/jwks.json",
    CORS_ORIGIN: "https://portal.customer-domain.net"
  };
  if (validate(valid).length) throw new Error("Production preflight positive self-test failed");
  const invalid = { ...valid, DATABASE_URL: "postgresql://localhost/db", OIDC_ISSUER: "http://identity.example.invalid", CORS_ORIGIN: "https://portal.example.invalid/path" };
  if (validate(invalid).length < 3) throw new Error("Production preflight negative self-test failed");
  const placeholderCases = [
    { ...valid, OIDC_ISSUER: "https://identity.example.invalid/tenant" },
    { ...valid, OIDC_JWKS_URL: "https://identity.example.com/jwks.json" },
    { ...valid, OIDC_AUDIENCE: "your-client-id" },
    { ...valid, DATABASE_URL: "postgresql://app@127.0.0.1:5432/assessment?sslmode=verify-full" }
  ];
  for (const candidate of placeholderCases) {
    if (!validate(candidate).some(error => error.includes("contains a placeholder or local-only value"))) {
      throw new Error("Production preflight placeholder rejection self-test failed");
    }
  }
  console.log("Production deployment preflight self-tests passed (positive and negative cases).");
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
