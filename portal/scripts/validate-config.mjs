import { readFile } from "node:fs/promises";

const source = await readFile(new URL("../config.js", import.meta.url), "utf8");
const required = [
  "apiBaseUrl",
  "authority",
  "clientId",
  "apiAudience",
  "redirectUri",
  "postLogoutRedirectUri",
  "scope"
];
const missing = required.filter((key) => !new RegExp(`\\b${key}\\s*:`).test(source));
if (missing.length) {
  console.error(`Portal configuration is missing required keys: ${missing.join(", ")}`);
  process.exit(1);
}
if (/clientSecret|client_secret|privateKey|private_key/.test(source)) {
  console.error("A private credential field must never be shipped in browser configuration.");
  process.exit(1);
}
console.log("Portal public configuration schema: valid.");
