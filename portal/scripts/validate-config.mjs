import { readFile } from "node:fs/promises";
import vm from "node:vm";
import assert from "node:assert/strict";
import { isPublicInternetHost } from "../src/public-host.js";
const hostCases = [
  ["10.0.0.5", false], ["172.16.0.1", false], ["192.168.1.2", false],
  ["169.254.1.2", false], ["100.64.0.1", false], ["127.0.0.1", false],
  ["8.8.8.8", true], ["api.company.com", true], ["api.internal", false],
  ["[::1]", false], ["[fe80::1]", false], ["[fc00::1]", false],
  ["[2001:db8::1]", false], ["[2606:4700:4700::1111]", true],
  ["[::ffff:10.0.0.1]", false]
];
for (const [host, expected] of hostCases) assert.equal(isPublicInternetHost(host), expected, `Unexpected public-host classification: ${host}`);
const source = await readFile(new URL("../public/config.js", import.meta.url), "utf8");
const sandbox = { window: { location: { origin: "https://portal.validation.invalid" } }, URL };
try { vm.runInNewContext(source, sandbox, { timeout: 1000 }); } catch (error) { console.error("Public portal configuration could not be parsed:", error.message); process.exit(1); }
const config = sandbox.window.GLOBAL_LINE_CONFIG;
if (!config || typeof config !== "object" || Array.isArray(config)) { console.error("window.GLOBAL_LINE_CONFIG must be an object."); process.exit(1); }
const allowed = new Set(["apiBaseUrl", "tenantId", "authority", "clientId", "apiAudience", "apiScope", "redirectUri", "postLogoutRedirectUri", "scope"]);
const unexpected = Object.keys(config).filter((key) => !allowed.has(key));
if (unexpected.length) { console.error("Unexpected public configuration properties are forbidden: " + unexpected.join(", ")); process.exit(1); }
const required = [...allowed];
const missing = required.filter((key) => typeof config[key] !== "string" || !config[key].trim());
if (missing.length) { console.error("Missing required Entra public config keys: " + missing.join(", ")); process.exit(1); }
const isLoopbackHost = (hostname) => { const host = hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase(); return host === "localhost" || host.endsWith(".localhost") || host === "0.0.0.0" || host === "::1" || host.startsWith("::ffff:") || /^127(?:\.\d{1,3}){3}$/.test(host); };
const isPlaceholder = (value) => { const normalized = value.toLowerCase(); if (["replace_", "todo", "changeme", "example.invalid", "example.com", "example.org", "localhost"].some(marker => normalized.includes(marker))) return true; try { return !isPublicInternetHost(new URL(value).hostname); } catch { return false; } };
const placeholders = required.filter((key) => isPlaceholder(config[key]));
const parseHttps = (value) => { try { const url = new URL(value); return value.startsWith("https://") && url.protocol === "https:" ? url : null; } catch { return null; } };
const guid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
if (!isPlaceholder(config.apiBaseUrl)) { const apiUrl = parseHttps(config.apiBaseUrl); if (!apiUrl || !isPublicInternetHost(apiUrl.hostname) || !config.apiBaseUrl.endsWith("/api/v1") || apiUrl.username || apiUrl.password) { console.error("apiBaseUrl must be HTTPS, contain no URL credentials, and end in /api/v1."); process.exit(1); } }
for (const key of ["tenantId", "clientId", "apiAudience"]) { if (!isPlaceholder(config[key]) && !guid.test(config[key])) { console.error(key + " must be a valid Microsoft Entra application/tenant GUID."); process.exit(1); } }
if (!isPlaceholder(config.authority) && !isPlaceholder(config.tenantId)) { const expected = "https://login.microsoftonline.com/" + config.tenantId + "/v2.0"; if (config.authority !== expected) { console.error("authority must be the single-tenant Microsoft Entra v2 authority for tenantId."); process.exit(1); } }
if (!isPlaceholder(config.apiScope) && !isPlaceholder(config.apiAudience)) { const expected = "api://" + config.apiAudience + "/access_as_user"; if (config.apiScope !== expected) { console.error("apiScope must equal api://{API app client ID}/access_as_user."); process.exit(1); } }
for (const key of ["redirectUri", "postLogoutRedirectUri"]) { if (!parseHttps(config[key])) { console.error(key + " must be an HTTPS URI."); process.exit(1); } }
if (!config.scope.split(" ").includes("openid")) { console.error("OIDC scope must include openid."); process.exit(1); }
if (placeholders.length) { console.warn("Unconfigured public settings: " + placeholders.join(", ")); if (process.argv.includes("--strict")) { console.error("Strict validation failed; deployment is blocked."); process.exit(1); } }
console.log("Microsoft Entra public configuration validation completed.");
