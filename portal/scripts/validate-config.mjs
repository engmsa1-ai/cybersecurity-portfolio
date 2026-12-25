import { readFile } from "node:fs/promises";

const source = await readFile(new URL("../config.js", import.meta.url), "utf8");
const required = ["apiBaseUrl", "authority", "clientId", "apiAudience", "redirectUri", "postLogoutRedirectUri", "scope"];
const missing = required.filter((key) => !new RegExp("\\\\b" + key + "\\\\s*:").test(source));
if (missing.length) { console.error("Missing required portal config keys: " + missing.join(", ")); process.exit(1); }

if (/\\b(clientSecret|client_secret|privateKey|private_key|secret)\\s*:/.test(source)) {
  console.error("Private credentials must never be shipped in browser configuration."); process.exit(1);
}

const values = Object.fromEntries(required.map((key) => {
  const match = source.match(new RegExp("\\\\b" + key + "\\\\s*:\\\\s*[\"\']([^\"\']*)[\"\']"));
  return [key, match?.[1] ?? ""];
}));
const placeholders = Object.entries(values).filter(([, value]) => !value || value.includes("example.invalid") || value.startsWith("REPLACE_")).map(([key]) => key);
if (placeholders.length) {
  console.warn("Unconfigured public settings: " + placeholders.join(", "));
  if (process.argv.includes("--strict")) { console.error("Strict validation failed; deployment is blocked."); process.exit(1); }
} else {
  const httpsFields = ["apiBaseUrl", "authority", "redirectUri", "postLogoutRedirectUri"];
  const invalidUrls = httpsFields.filter((key) => { try { return new URL(values[key]).protocol !== "https:"; } catch { return true; } });
  if (invalidUrls.length) { console.error("HTTPS URLs required for: " + invalidUrls.join(", ")); process.exit(1); }
  if (!values.apiBaseUrl.replace(/\\/$/, "").endsWith("/api/v1")) { console.error("apiBaseUrl must end in /api/v1."); process.exit(1); }
  if (!values.scope.split(/\\s+/).includes("openid")) { console.error("OIDC scope must include openid."); process.exit(1); }
  if (values.clientId.length < 3 || values.apiAudience.length < 3) { console.error("clientId and apiAudience must be provider-issued identifiers."); process.exit(1); }
}
console.log("Portal public configuration validation completed.");
