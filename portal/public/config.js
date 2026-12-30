// Public SPA configuration only. Never put client secrets, private keys, or API credentials here.
window.GLOBAL_LINE_CONFIG = Object.freeze({
  apiBaseUrl: "https://api.example.invalid/api/v1",
  tenantId: "REPLACE_WITH_ENTRA_TENANT_ID",
  authority: "https://login.microsoftonline.com/REPLACE_WITH_ENTRA_TENANT_ID/v2.0",
  clientId: "REPLACE_WITH_ENTRA_SPA_APP_CLIENT_ID",
  apiAudience: "REPLACE_WITH_ENTRA_API_APP_CLIENT_ID",
  apiScope: "api://REPLACE_WITH_ENTRA_API_APP_CLIENT_ID/access_as_user",
  redirectUri: window.location.origin + "/",
  postLogoutRedirectUri: window.location.origin + "/",
  scope: "openid profile email"
});
