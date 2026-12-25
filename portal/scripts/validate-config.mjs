import { readFile } from "node:fs/promises";

// Validate the exact file Vite copies to dist/ and index.html loads at /config.js.
const source = await readFile(new URL("../public/config.js", import.meta.url), "utf8");
const required = ["apiBaseUrl", "authority", "clientId", "apiAudience", "redirectUri", "postLogoutRedirectUri", "scope"];
const values = Object.fromEntries(required.map((key) => {
  const match = source.match(new RegExp("\\b" + key + "\\s*:\\s*([^,\\n]+)"));
  return [key, match?.[1]?.trim() ?? ""];
}));
const missing = required.filter((key) => !values[key]);
if (missing.length) {
  console.error("Missing required public config keys: " + missing.join(", "));
  process.exit(1);
}

// Browser configuration must never contain private credentials or server connection details.
const sensitiveKey = /["']?[a-z0-9]*(?:secret|private[_-]?key|password|passwd|credential|api[_-]?key|access[_-]?token|refresh[_-]?token|database[_-]?url|connection[_-]?string|storage[_-]?(?:key|secret|token))[a-z0-9]*["']?\s*:/i;
const sensitiveMatch = source.match(sensitiveKey);
if (sensitiveMatch) {
  console.error("Sensitive browser configuration property is forbidden: " + sensitiveMatch[0]);
  process.exit(1);
}

const unquote = (value) => value.replace(/^["']|["']$/g, "").trim();
const isPlaceholder = (value) => {
  const v = unquote(value);
  return !v || /example\.invalid|^REPLACE_|^TODO$|^CHANGEME$/i.test(v);
};
const placeholders = Object.entries(values).filter(([, value]) => isPlaceholder(value)).map(([key]) => key);
const literal = (key) => unquote(values[key]);
const validHttps = (value) => {
  try { return new URL(value).protocol === "https:"; } catch { return false; }
};

// Validate each configured value even when other settings are still placeholders.
for (const key of ["apiBaseUrl", "authority"]) {
  if (!isPlaceholder(values[key]) && !validHttps(literal(key))) {
    console.error(key + " must be a valid HTTPS URL.");
    process.exit(1);
  }
}
if (!isPlaceholder(values.apiBaseUrl) && !literal("apiBaseUrl").replace(/\/$/, "").endsWith("/api/v1")) {
  console.error("apiBaseUrl must end in /api/v1.");
  process.exit(1);
}

const approvedRedirect = 'window.location.origin + "/"';
for (const key of ["redirectUri", "postLogoutRedirectUri"]) {
  const normalized = values[key].replace(/\s+/g, "");
  if (!isPlaceholder(values[key]) && normalized !== approvedRedirect.replace(/\s+/g, "") && !validHttps(literal(key))) {
    console.error(key + " must be HTTPS or use the approved same-origin root expression.");
    process.exit(1);
  }
}
if (!isPlaceholder(values.scope) && !literal("scope").split(/\s+/).includes("openid")) {
  console.error("OIDC scope must include openid.");
  process.exit(1);
}
for (const key of ["clientId", "apiAudience"]) {
  if (!isPlaceholder(values[key]) && literal(key).length < 3) {
    console.error(key + " must contain a provider-issued public identifier.");
    process.exit(1);
  }
}

if (placeholders.length) {
  console.warn("Unconfigured public settings: " + placeholders.join(", "));
  if (process.argv.includes("--strict")) {
    console.error("Strict validation failed; deployment is blocked.");
    process.exit(1);
  }
}
console.log("Portal public configuration validation completed.");
