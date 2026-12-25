import { readFile } from "node:fs/promises";

const source = await readFile(new URL("../config.js", import.meta.url), "utf8");
const required = ["apiBaseUrl", "authority", "clientId", "apiAudience", "redirectUri", "postLogoutRedirectUri", "scope"];
const values = Object.fromEntries(required.map((key) => {
  const match = source.match(new RegExp("\\b" + key + "\\s*:\\s*([^,\\n]+)"));
  return [key, match?.[1]?.trim() ?? ""];
}));
const missing = required.filter((key) => !values[key]);
if (missing.length) { console.error("Missing required portal config keys: " + missing.join(", ")); process.exit(1); }

const privateKeyPattern = /\b[a-z0-9]*(?:secret|private[_-]?key|client[_-]?credential|password|passwd|database[_-]?url|connection[_-]?string|access[_-]?token|refresh[_-]?token|api[_-]?key|storage[_-]?(?:key|secret|token))\b\s*:/i;
if (privateKeyPattern.test(source)) {
  console.error("A private credential or server-side connection field was found in browser configuration."); process.exit(1);
}

const unquote = (value) => value.replace(/^[\"\']|[\"\']$/g, "").trim();
const placeholders = Object.entries(values).filter(([, value]) => {
  const literal = unquote(value);
  return /example\\.invalid|^REPLACE_|^TODO$|^CHANGEME$/i.test(literal) || literal.length === 0;
}).map(([key]) => key);

const urlValue = (key) => unquote(values[key]);
const validateHttps = (key) => {
  try { return new URL(urlValue(key)).protocol === "https:"; } catch { return false; }
};

for (const key of ["apiBaseUrl", "authority"]) {
  if (!placeholders.includes(key) && !validateHttps(key)) { console.error(key + " must be a valid HTTPS URL."); process.exit(1); }
}
if (!placeholders.includes("apiBaseUrl") && !urlValue("apiBaseUrl").replace(/\/$/, "").endsWith("/api/v1")) {
  console.error("apiBaseUrl must end in /api/v1."); process.exit(1);
}

const redirectExpression = "window.location.origin + \"/\"";
for (const key of ["redirectUri", "postLogoutRedirectUri"]) {
  const value = values[key].replace(/\s+/g, "");
  const allowedDynamic = value === redirectExpression.replace(/\s+/g, "");
  if (!placeholders.includes(key) && !allowedDynamic && !validateHttps(key)) {
    console.error(key + " must be a valid HTTPS URL or the approved same-origin root expression."); process.exit(1);
  }
}

if (!placeholders.includes("scope") && !unquote(values.scope).split(/\s+/).includes("openid")) {
  console.error("OIDC scope must include openid."); process.exit(1);
}
for (const key of ["clientId", "apiAudience"]) {
  if (!placeholders.includes(key) && unquote(values[key]).length < 3) {
    console.error(key + " must contain a provider-issued public identifier."); process.exit(1);
  }
}

if (placeholders.length) {
  console.warn("Unconfigured public settings: " + placeholders.join(", "));
  if (process.argv.includes("--strict")) { console.error("Strict validation failed; deployment is blocked."); process.exit(1); }
}
console.log("Portal public configuration validation completed.");
