// Replace these placeholders with values supplied by your approved identity and API administrators.
window.GLOBAL_LINE_CONFIG = Object.freeze({
  apiBaseUrl: "https://api.example.invalid/api/v1",
  authority: "https://identity.example.invalid",
  clientId: "REPLACE_WITH_PUBLIC_OIDC_CLIENT_ID",
  apiAudience: "REPLACE_WITH_API_AUDIENCE",
  redirectUri: window.location.origin + "/",
  postLogoutRedirectUri: window.location.origin + "/",
  scope: "openid profile email"
});
