// Public browser configuration only. Never place client secrets or private keys here.
window.GLOBAL_LINE_CONFIG = Object.freeze({
  apiBaseUrl: "https://api.example.invalid/api/v1",
  authority: "https://identity.example.invalid",
  clientId: "REPLACE_WITH_PUBLIC_OIDC_CLIENT_ID",
  apiAudience: "REPLACE_WITH_API_AUDIENCE",
  redirectUri: window.location.origin + "/",
  postLogoutRedirectUri: window.location.origin + "/",
  scope: "openid profile email"
});
