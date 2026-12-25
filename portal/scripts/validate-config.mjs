import { readFile } from "node:fs/promises";

// Validate the exact public config copied by Vite to dist/config.js.
const source = await readFile(new URL("../public/config.js", import.meta.url), "utf8");
const required = ["apiBaseUrl", "tenantId", "authority", "clientId", "apiAudience", "apiScope", "redirectUri", "postLogoutRedirectUri", "scope"];
const values = Object.fromEntries(required.map((key) => {
  const match = source.match(new RegExp("\\\\b" + key + "\\\\s*:\\\\s*([^,\\\\n]+)"));
  return [key, match?.[1]?.trim() ?? ""];
}));
const missing = required.filter((key) => !values[key]);
if (missing.length) {
  console.error("Missing required Entra public config keys: " + missing.join(", "));
  process.exit(1);
}

// A browser bundle must never contain private credentials or server connection details.
const sensitiveKey = /["']?[a-z0-9]*(?:secret|private[_-]?key|password|passwd|credential|api[_-]?key|access[_-]?token|refresh[_-]?token|database[_-]?url|connection[_-]?string|storage[_-]?(?:key|secret|token))["']?\\s*:/i;
const sensitiveMatch = source.match(sensitiveKey);
if (sensitiveMatch) {
  console.error("Sensitive browser configuration property is forbidden: " + sensitiveMatch[0]);
  process.exit(1);
}
const unquote = (value) => value.replace(/^["']|["']$/g, "").trim();
const literal = (key) => unquote(values[key]);
const isPlaceholder = (value) => {
  const v = unquote(value);
  return !v || /example\\.invalid|^REPLACE_|^TODO$|^CHANGEME$/i.test(v);
};
const placeholders = Object.entries(values).filter(([, value]) => isPlaceholder(value)).map(([key]) => key);
const validHttps = (value) => {
  try { return new URL(value).protocol === "https:"; } catch { return false; }
};
const guid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

if (!isPlaceholder(values.apiBaseUrl) && (!validHttps(literal("apiBaseUrl")) || !literal("apiBaseUrl").replace(/\\/$/, "").endsWith("/api/v1"))) {
  console.error("apiBaseUrl must be HTTPS and end in /api/v1.");
  process.exit(1);
}
if (!isPlaceholder(values.tenantId) && !guid.test(literal("tenantId"))) {
  console.error("tenantId must be a Microsoft Entra Directory (tenant) ID GUID.");
  process.exit(1);
}
if (!isPlaceholder(values.apiAudience) && !guid.test(literal("apiAudience"))) {
  console.error("apiAudience must be the API app registration client ID GUID.");
  process.exit(1);
}
if (!isPlaceholder(values.authority) && values.tenantId && !isPlaceholder(values.tenantId)) {
  const expected = `https://login.microsoftonline.com/${literal("tenantId")}/v2.0`;
  if (literal("authority").replace(/\\/$/, "") !== expected) {
    console.error("authority must be the single-tenant Microsoft Entra v2 authority for tenantId.");
    process.exit(1);
  }
}
if (!isPlaceholder(values.apiScope) && !isPlaceholder(values.apiAudience)) {
  const expected = `api://${literal("apiAudience")}/access_as_user`;
  if (literal("apiScope") !== expected) {
    console.error("apiScope must equal api://{API app client ID}/access_as_user.");
    process.exit(1);
  }
}
for (const key of ["redirectUri", "postLogoutRedirectUri"]) {
  const normalized = values[key].replace(/\\s+/g, "");
  const approvedRedirect = 'window.location.origin + "/"';
  if (!isPlaceholder(values[key]) && normalized !== approvedRedirect.replace(/\\s+/g, "") && !validHttps(literal(key))) {
    console.error(key + " must be HTTPS or use the approved same-origin root expression.");
    process.exit(1);
  }
}
if (!isPlaceholder(values.scope) && !literal("scope").split(/\\s+/).includes("openid")) {
  console.error("OIDC scope must include openid.");
  process.exit(1);
}
if (!isPlaceholder(values.clientId) && literal("clientId").length < 3) {
  console.error("clientId must contain the public SPA app registration client ID.");
  process.exit(1);
}
if (placeholders.length) {
  console.warn("Unconfigured public settings: " + placeholders.join(", "));
  if (process.argv.includes("--strict")) {
    console.error("Strict validation failed; deployment is blocked.");
    process.exit(1);
  }
}
console.log("Microsoft Entra public configuration validation completed.");
