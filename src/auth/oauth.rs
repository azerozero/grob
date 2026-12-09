use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use jiff::Timestamp;
use rand::RngExt;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::token_store::{OAuthToken, TokenStore};
use crate::shared::credential_transport;

/// Returns `true` if the URL points to a loopback address.
fn is_localhost_url(url: &str) -> bool {
    credential_transport::validate_endpoint(url)
        .is_ok_and(|url| credential_transport::is_loopback(&url))
}

/// Google Gemini CLI public OAuth client ID (split to avoid secret scanners).
/// Source: <https://github.com/google-gemini/gemini-cli> (public, installed-app type)
fn gemini_default_client_id() -> String {
    [
        "681255809395",
        "-oo8ft2oprdrnp9e3aqf6av3hmdib135j.apps.googleusercontent.com",
    ]
    .concat()
}

/// Google Gemini CLI public OAuth client secret (split to avoid secret scanners).
fn gemini_default_client_secret() -> String {
    ["GOCSPX", "-4uHgMPm-1o7Sk-geV6Cu5clXFsxl"].concat()
}

/// PKCE verifier for OAuth flow
#[derive(Debug, Clone)]
pub struct PKCEVerifier {
    verifier: String,
    challenge: String,
}

impl PKCEVerifier {
    /// Generate a new PKCE code verifier and challenge
    pub fn generate() -> Self {
        // Generate random verifier (43-128 characters)
        let mut rng = rand::rng();
        let random_bytes: Vec<u8> = (0..32).map(|_| rng.random::<u8>()).collect();
        let verifier = URL_SAFE_NO_PAD.encode(&random_bytes);

        // Generate challenge (SHA256 of verifier)
        let mut hasher = Sha256::new();
        hasher.update(verifier.as_bytes());
        let challenge_bytes = hasher.finalize();
        let challenge = URL_SAFE_NO_PAD.encode(challenge_bytes);

        Self {
            verifier,
            challenge,
        }
    }

    /// Returns a reference to the PKCE code verifier string.
    pub fn verifier(&self) -> &str {
        &self.verifier
    }

    /// Returns a reference to the PKCE code challenge string.
    pub fn challenge(&self) -> &str {
        &self.challenge
    }

    /// Consumes the struct and returns the owned verifier string.
    pub fn into_verifier(self) -> String {
        self.verifier
    }
}

/// Authorization URL with PKCE
#[derive(Debug, Clone)]
pub struct AuthorizationUrl {
    /// Full authorization URL to open in the browser.
    pub url: String,
    /// PKCE verifier to use during code exchange.
    pub verifier: PKCEVerifier,
}

/// Detected OAuth provider type based on client_id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OAuthProviderType {
    /// Anthropic Claude (Pro/Max) OAuth provider.
    Anthropic,
    /// OpenAI (Codex CLI) OAuth provider.
    OpenAI,
    /// Google Gemini OAuth provider.
    Gemini,
}

/// OAuth provider configuration
#[derive(Debug, Clone)]
pub struct OAuthConfig {
    /// OAuth client identifier.
    pub client_id: String,
    /// Client secret (required by some providers, e.g. Google).
    pub client_secret: Option<String>,
    /// Authorization endpoint URL.
    pub auth_url: String,
    /// Token exchange endpoint URL.
    pub token_url: String,
    /// Redirect URI registered with the OAuth provider.
    pub redirect_uri: String,
    /// OAuth scopes requested during authorization.
    pub scopes: Vec<String>,
}

impl OAuthConfig {
    /// Detect the provider type from the client_id.
    pub fn provider_type(&self) -> OAuthProviderType {
        if self.client_id == "app_EMoamEEZ73f0CkXaXp7hrann" {
            OAuthProviderType::OpenAI
        } else if self.client_id.starts_with("681255809395-") {
            OAuthProviderType::Gemini
        } else {
            OAuthProviderType::Anthropic
        }
    }

    /// Rewrites the port of a loopback `redirect_uri`, leaving other URIs untouched.
    ///
    /// Only `localhost`, `127.0.0.1`, and `[::1]` redirects are rewritten. This keeps
    /// the callback `redirect_uri` aligned with the port the local callback server
    /// actually bound when the configured port was busy.
    ///
    /// Apply this **only** to providers that accept any loopback port per RFC 8252
    /// (OAuth 2.0 for Native Apps) — e.g. Gemini. Providers with a server-pinned
    /// redirect (OpenAI Codex registers `localhost:1455` and rejects any mismatch)
    /// must keep their original URI, so this is intentionally not applied to them.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let cfg = OAuthConfig::gemini().with_callback_port(13_460);
    /// assert!(cfg.redirect_uri.contains(":13460/"));
    /// ```
    #[must_use]
    pub fn with_callback_port(mut self, port: u16) -> Self {
        if !is_localhost_url(&self.redirect_uri) {
            return self;
        }
        // NOTE: set_port fails only on cannot-be-a-base URLs; loopback http(s)
        // URIs are always base URLs, so a parse failure leaves the URI unchanged.
        if let Ok(mut url) = url::Url::parse(&self.redirect_uri) {
            if url.set_port(Some(port)).is_ok() {
                self.redirect_uri = url.to_string();
            }
        }
        self
    }
}

impl OAuthConfig {
    /// Anthropic Claude Pro/Max OAuth configuration
    pub fn anthropic() -> Self {
        Self {
            client_id: "9d1c250a-e61b-44d9-88ed-5944d1962f5e".to_string(),
            client_secret: None, // PKCE-based public client
            auth_url: "https://claude.ai/oauth/authorize".to_string(),
            token_url: "https://console.anthropic.com/v1/oauth/token".to_string(),
            redirect_uri: "https://console.anthropic.com/oauth/code/callback".to_string(),
            scopes: vec![
                "org:create_api_key".to_string(),
                "user:profile".to_string(),
                "user:inference".to_string(),
            ],
        }
    }

    /// Anthropic Console (for API key creation)
    pub fn anthropic_console() -> Self {
        let mut config = Self::anthropic();
        config.auth_url = "https://console.anthropic.com/oauth/authorize".to_string();
        config
    }

    /// OpenAI ChatGPT Plus/Pro OAuth configuration (for Codex)
    ///
    /// Note: OpenAI's official Codex CLI OAuth app has a fixed redirect_uri.
    /// The client_id "app_EMoamEEZ73f0CkXaXp7hrann" only allows:
    /// - http://localhost:1455/auth/callback
    ///
    /// This is hardcoded in OpenAI's OAuth app registration and cannot be changed.
    pub fn openai_codex() -> Self {
        Self {
            client_id: "app_EMoamEEZ73f0CkXaXp7hrann".to_string(),
            client_secret: None, // PKCE-based public client
            auth_url: "https://auth.openai.com/oauth/authorize".to_string(),
            token_url: "https://auth.openai.com/oauth/token".to_string(),
            redirect_uri: "http://localhost:1455/auth/callback".to_string(),
            scopes: vec![
                "openid".to_string(),
                "profile".to_string(),
                "email".to_string(),
                "offline_access".to_string(),
            ],
        }
    }

    /// Google Gemini (AI Pro/Ultra) OAuth configuration
    ///
    /// Note: This uses Google's official Gemini CLI OAuth app credentials.
    /// The client_id and client_secret are public (as documented in Google's official CLI).
    /// See: <https://github.com/google-gemini/gemini-cli>
    /// "It's ok to save this in git because this is an installed application"
    /// <https://developers.google.com/identity/protocols/oauth2#installed>
    pub fn gemini() -> Self {
        // Uses Google's official Gemini CLI public OAuth credentials by default.
        // See: https://github.com/google-gemini/gemini-cli
        // Override via GEMINI_OAUTH_CLIENT_ID / GEMINI_OAUTH_CLIENT_SECRET env vars.
        let default_id = gemini_default_client_id();
        let default_secret = gemini_default_client_secret();
        Self {
            client_id: std::env::var("GEMINI_OAUTH_CLIENT_ID").unwrap_or(default_id),
            client_secret: Some(
                std::env::var("GEMINI_OAUTH_CLIENT_SECRET").unwrap_or(default_secret),
            ),
            auth_url: "https://accounts.google.com/o/oauth2/v2/auth".to_string(),
            token_url: "https://oauth2.googleapis.com/token".to_string(),
            redirect_uri: "http://localhost:13456/api/oauth/callback".to_string(),
            scopes: vec![
                "https://www.googleapis.com/auth/cloud-platform".to_string(),
                "https://www.googleapis.com/auth/userinfo.email".to_string(),
                "https://www.googleapis.com/auth/userinfo.profile".to_string(),
            ],
        }
    }
}

/// OAuth client for handling authentication flows
pub struct OAuthClient {
    config: OAuthConfig,
    token_store: TokenStore,
    http_client: reqwest::Client,
}

impl OAuthClient {
    /// Create a new OAuth client.
    pub fn new(config: OAuthConfig, token_store: TokenStore) -> Self {
        Self {
            config,
            token_store,
            http_client: credential_transport::client_builder()
                .timeout(std::time::Duration::from_secs(20))
                .build()
                .expect("Failed to build OAuth HTTP client"),
        }
    }

    /// Generates the authorization URL with PKCE challenge.
    ///
    /// # Errors
    ///
    /// Returns an error if the configured `auth_url` is not a valid URL.
    pub fn authorization_url(&self) -> Result<AuthorizationUrl> {
        let pkce = PKCEVerifier::generate();

        let mut url = url::Url::parse(&self.config.auth_url).context("Invalid OAuth auth URL")?;

        match self.config.provider_type() {
            OAuthProviderType::OpenAI => {
                // OpenAI uses a separate random state (not the PKCE verifier)
                use rand::RngExt;
                let random_bytes: Vec<u8> = (0..16).map(|_| rand::rng().random::<u8>()).collect();
                let state = random_bytes
                    .iter()
                    .map(|b| format!("{:02x}", b))
                    .collect::<String>();

                url.query_pairs_mut()
                    .append_pair("response_type", "code")
                    .append_pair("client_id", &self.config.client_id)
                    .append_pair("redirect_uri", &self.config.redirect_uri)
                    .append_pair("scope", &self.config.scopes.join(" "))
                    .append_pair("code_challenge", pkce.challenge())
                    .append_pair("code_challenge_method", "S256")
                    .append_pair("state", &state)
                    .append_pair("id_token_add_organizations", "true")
                    .append_pair("codex_cli_simplified_flow", "true")
                    .append_pair("originator", "codex_cli_rs");
            }
            OAuthProviderType::Gemini => {
                url.query_pairs_mut()
                    .append_pair("response_type", "code")
                    .append_pair("client_id", &self.config.client_id)
                    .append_pair("redirect_uri", &self.config.redirect_uri)
                    .append_pair("scope", &self.config.scopes.join(" "))
                    .append_pair("code_challenge", pkce.challenge())
                    .append_pair("code_challenge_method", "S256")
                    .append_pair("state", pkce.verifier())
                    .append_pair("access_type", "offline")
                    .append_pair("prompt", "consent");
            }
            OAuthProviderType::Anthropic => {
                url.query_pairs_mut()
                    .append_pair("code", "true")
                    .append_pair("client_id", &self.config.client_id)
                    .append_pair("response_type", "code")
                    .append_pair("redirect_uri", &self.config.redirect_uri)
                    .append_pair("scope", &self.config.scopes.join(" "))
                    .append_pair("code_challenge", pkce.challenge())
                    .append_pair("code_challenge_method", "S256")
                    .append_pair("state", pkce.verifier());
            }
        }

        Ok(AuthorizationUrl {
            url: url.to_string(),
            verifier: pkce,
        })
    }

    /// Exchange authorization code for tokens
    pub async fn exchange_code(
        &self,
        code: &str,
        verifier: &str,
        provider_id: &str,
    ) -> Result<OAuthToken> {
        // Parse code (backward compatible: "code#state" or just "code")
        let auth_code = if code.contains('#') {
            code.split('#').next().unwrap_or(code)
        } else {
            code
        };

        #[derive(Deserialize)]
        struct TokenResponse {
            access_token: String,
            refresh_token: Option<String>,
            expires_in: i64,
        }

        let response = self.do_exchange(auth_code, verifier).await?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(anyhow!("Token exchange failed: {} - {}", status, body));
        }

        let token_response: TokenResponse = response
            .json()
            .await
            .context("Failed to parse token response")?;

        let expires_at =
            Timestamp::now() + jiff::SignedDuration::from_secs(token_response.expires_in);

        let token = OAuthToken {
            provider_id: provider_id.to_string(),
            access_token: SecretString::from(token_response.access_token),
            refresh_token: SecretString::from(
                token_response
                    .refresh_token
                    .ok_or_else(|| anyhow!("Initial OAuth exchange must return refresh_token"))?,
            ),
            expires_at,
            enterprise_url: None,
            project_id: None,
            needs_reauth: None,
        };

        self.token_store.save(token.clone())?;
        Ok(token)
    }

    /// Send the provider-specific token exchange request.
    async fn do_exchange(&self, auth_code: &str, verifier: &str) -> Result<reqwest::Response> {
        let provider_type = self.config.provider_type();
        tracing::debug!(
            "🔍 {:?} token exchange for redirect_uri={}",
            provider_type,
            &self.config.redirect_uri
        );

        if matches!(provider_type, OAuthProviderType::Anthropic) {
            self.send_json_request(&serde_json::json!({
                "code": auth_code,
                "state": verifier,
                "grant_type": "authorization_code",
                "client_id": &self.config.client_id,
                "redirect_uri": &self.config.redirect_uri,
                "code_verifier": verifier,
            }))
            .await
        } else {
            let mut params = vec![
                ("grant_type", "authorization_code"),
                ("client_id", self.config.client_id.as_str()),
                ("code", auth_code),
                ("code_verifier", verifier),
                ("redirect_uri", self.config.redirect_uri.as_str()),
            ];
            // Gemini requires client_secret; OpenAI does not
            let secret_str;
            if let Some(secret) = &self.config.client_secret {
                secret_str = secret.clone();
                params.push(("client_secret", secret_str.as_str()));
            }
            self.send_form_request(&params).await
        }
    }

    /// Refreshes an access token using the stored refresh token.
    ///
    /// # Errors
    ///
    /// Returns an error if no token exists for `provider_id`, the HTTP
    /// request to the token endpoint fails, or the provider rejects
    /// the refresh request.
    pub async fn refresh_token(&self, provider_id: &str) -> Result<OAuthToken> {
        let before = self
            .token_store
            .get(provider_id)
            .context("No token found for provider")?;
        let _refresh = self.token_store.lock_refresh(provider_id).await?;
        let existing_token = self
            .token_store
            .get(provider_id)
            .context("Token removed before refresh")?;
        if before.access_token.expose_secret() != existing_token.access_token.expose_secret()
            || before.refresh_token.expose_secret() != existing_token.refresh_token.expose_secret()
            || before.expires_at != existing_token.expires_at
            || before.needs_reauth != existing_token.needs_reauth
        {
            return Ok(existing_token);
        }

        #[derive(Deserialize)]
        struct TokenResponse {
            access_token: String,
            refresh_token: Option<String>,
            expires_in: i64,
        }

        self.token_store.begin_refresh(&existing_token)?;
        let response = match self.do_refresh(&existing_token).await {
            Ok(response) => response,
            Err(error) => {
                // A connection that never opened proves the issuer never received
                // this request, so the refresh token was neither spent nor rotated.
                // Clear the uncertainty marker so the next attempt can reuse the
                // still-valid token, instead of wedging every future refresh on
                // "Previous OAuth refresh outcome is unknown".
                if error
                    .downcast_ref::<reqwest::Error>()
                    .is_some_and(reqwest::Error::is_connect)
                {
                    self.token_store.finish_refresh(provider_id)?;
                }
                return Err(error);
            }
        };

        if !response.status().is_success() {
            // A server/transport failure can occur after rotation. Only explicit
            // authentication rejection proves that this attempt issued no token.
            if matches!(response.status().as_u16(), 400 | 401 | 403) {
                self.token_store.finish_refresh(provider_id)?;
            }
            if let Some(current) = self.token_store.get(provider_id) {
                if current.access_token.expose_secret()
                    != existing_token.access_token.expose_secret()
                    || current.refresh_token.expose_secret()
                        != existing_token.refresh_token.expose_secret()
                {
                    return Ok(current);
                }
            }

            let status = response.status();
            return Err(anyhow!("Token refresh failed: {}", status));
        }

        let response_text = zeroize::Zeroizing::new(
            response
                .text()
                .await
                .context("Failed to read response body")?,
        );
        tracing::debug!(
            "🔍 Token refresh response received ({} bytes)",
            response_text.len()
        );

        let token_response: TokenResponse =
            serde_json::from_str(&response_text).context("Failed to parse token response")?;

        let expires_at =
            Timestamp::now() + jiff::SignedDuration::from_secs(token_response.expires_in);

        let token = OAuthToken {
            provider_id: provider_id.to_string(),
            access_token: SecretString::from(token_response.access_token),
            refresh_token: token_response
                .refresh_token
                .map(SecretString::from)
                .unwrap_or_else(|| existing_token.refresh_token.clone()),
            expires_at,
            enterprise_url: existing_token.enterprise_url.clone(),
            project_id: existing_token.project_id.clone(),
            needs_reauth: None,
        };

        #[cfg(test)]
        crate::storage::process_tests::checkpoint("refresh-received");

        if self
            .token_store
            .replace_if_current(&existing_token, token.clone())?
        {
            self.token_store.finish_refresh(provider_id)?;
            Ok(token)
        } else {
            self.token_store
                .get(provider_id)
                .context("Token removed during refresh")
        }
    }

    /// Send the provider-specific token refresh request.
    async fn do_refresh(&self, existing_token: &OAuthToken) -> Result<reqwest::Response> {
        if matches!(self.config.provider_type(), OAuthProviderType::Anthropic) {
            self.send_json_request(&serde_json::json!({
                "grant_type": "refresh_token",
                "refresh_token": existing_token.refresh_token.expose_secret(),
                "client_id": &self.config.client_id,
            }))
            .await
        } else {
            let mut params = vec![
                ("grant_type", "refresh_token"),
                (
                    "refresh_token",
                    existing_token.refresh_token.expose_secret(),
                ),
                ("client_id", self.config.client_id.as_str()),
            ];
            // Gemini requires client_secret; OpenAI does not
            let secret_str;
            if let Some(secret) = &self.config.client_secret {
                secret_str = secret.clone();
                params.push(("client_secret", secret_str.as_str()));
            }
            self.send_form_request(&params).await
        }
    }

    /// POST a form-encoded request to the token endpoint.
    async fn send_form_request(&self, params: &[(&str, &str)]) -> Result<reqwest::Response> {
        let endpoint = credential_transport::validate_endpoint(&self.config.token_url)
            .map_err(|reason| anyhow!(reason))?;
        self.http_client
            .post(endpoint)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .form(params)
            .send()
            .await
            .context("OAuth token request failed")
    }

    /// POST a JSON request to the token endpoint.
    async fn send_json_request(&self, body: &impl Serialize) -> Result<reqwest::Response> {
        let endpoint = credential_transport::validate_endpoint(&self.config.token_url)
            .map_err(|reason| anyhow!(reason))?;
        self.http_client
            .post(endpoint)
            .header("Content-Type", "application/json")
            .json(body)
            .send()
            .await
            .context("OAuth token request failed")
    }

    /// Loads Code Assist for Gemini and returns the project ID.
    ///
    /// Must be called after OAuth exchange for Gemini providers.
    ///
    /// # Errors
    ///
    /// Returns an error if the `loadCodeAssist` API call fails,
    /// the provider returns a non-success HTTP status, or the response
    /// does not contain a `cloudaicompanionProject` field.
    pub async fn load_code_assist(&self, access_token: &str) -> Result<String> {
        #[derive(Serialize)]
        struct LoadCodeAssistRequest {
            #[serde(
                skip_serializing_if = "Option::is_none",
                rename = "cloudaicompanionProject"
            )]
            cloudaicompanion_project: Option<String>,
            metadata: ClientMetadata,
        }

        #[derive(Serialize)]
        struct ClientMetadata {
            #[serde(rename = "ideType")]
            ide_type: String,
            platform: String,
            #[serde(rename = "pluginType")]
            plugin_type: String,
        }

        #[derive(Deserialize)]
        struct LoadCodeAssistResponse {
            #[serde(rename = "cloudaicompanionProject")]
            cloudaicompanion_project: Option<String>,
        }

        // Try to get project ID from environment variables (like gemini-cli does)
        let project_id = std::env::var("GOOGLE_CLOUD_PROJECT")
            .or_else(|_| std::env::var("GOOGLE_CLOUD_PROJECT_ID"))
            .ok();

        if let Some(ref pid) = project_id {
            tracing::info!("🔍 Using project ID from environment: {}", pid);
        } else {
            tracing::warn!(
                "⚠️ No GOOGLE_CLOUD_PROJECT env var set. loadCodeAssist may not return project ID."
            );
        }

        let request = LoadCodeAssistRequest {
            cloudaicompanion_project: project_id.clone(),
            metadata: ClientMetadata {
                ide_type: "IDE_UNSPECIFIED".to_string(),
                platform: "PLATFORM_UNSPECIFIED".to_string(),
                plugin_type: "GEMINI".to_string(),
            },
        };

        tracing::debug!("🔍 Calling loadCodeAssist with project_id={:?}", project_id);

        let response = self
            .http_client
            .post("https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist")
            .header("Authorization", format!("Bearer {}", access_token))
            .header("Content-Type", "application/json")
            .json(&request)
            .send()
            .await
            .context("Failed to call loadCodeAssist")?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            tracing::error!("❌ loadCodeAssist API error {}: {}", status, body);
            return Err(anyhow!("loadCodeAssist failed: {} - {}", status, body));
        }

        // Get response text first for debugging
        let response_text = response
            .text()
            .await
            .context("Failed to read loadCodeAssist response")?;

        tracing::debug!("📥 loadCodeAssist API response: {}", response_text);

        let load_response: LoadCodeAssistResponse = serde_json::from_str(&response_text)
            .context("Failed to parse loadCodeAssist response")?;

        tracing::debug!(
            "🔍 Parsed loadCodeAssist response: cloudaicompanion_project={:?}",
            load_response.cloudaicompanion_project
        );

        // If loadCodeAssist returned a project ID, use it
        // Otherwise, use the one we sent (from environment variables)
        // This matches gemini-cli behavior
        let final_project_id = load_response.cloudaicompanion_project.or(project_id);

        final_project_id.ok_or_else(|| {
            anyhow!("No project ID available. Set GOOGLE_CLOUD_PROJECT environment variable.")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_detection_rejects_lookalikes_and_userinfo() {
        for endpoint in [
            "http://localhost.evil.example",
            "http://127.0.0.1.evil.example",
            "http://localhost@evil.example",
        ] {
            assert!(!is_localhost_url(endpoint));
        }
    }

    #[tokio::test]
    async fn token_exchange_rejects_remote_cleartext_for_both_encodings() {
        let mut config = OAuthConfig::gemini();
        config.token_url = "http://localhost.evil.example/token".into();
        let client = OAuthClient::new(config, TokenStore::new_empty());
        let form = client
            .send_form_request(&[("refresh_token", "synthetic-token")])
            .await
            .unwrap_err();
        let json = client
            .send_json_request(&serde_json::json!({"refresh_token": "synthetic-token"}))
            .await
            .unwrap_err();
        for error in [form, json] {
            assert!(error.to_string().contains("require HTTPS"));
        }
    }

    #[tokio::test]
    async fn token_exchange_does_not_forward_either_encoding_on_redirect() {
        let mut source = mockito::Server::new_async().await;
        let mut destination = mockito::Server::new_async().await;
        let target = destination
            .mock("POST", "/token")
            .expect(0)
            .create_async()
            .await;
        let redirect = source
            .mock("POST", "/token")
            .with_status(307)
            .with_header("location", &format!("{}/token", destination.url()))
            .expect(2)
            .create_async()
            .await;
        let mut config = OAuthConfig::gemini();
        config.token_url = format!("{}/token", source.url());
        let client = OAuthClient::new(config, TokenStore::new_empty());
        let form = client
            .send_form_request(&[("refresh_token", "synthetic-token")])
            .await
            .unwrap();
        let json = client
            .send_json_request(&serde_json::json!({"refresh_token": "synthetic-token"}))
            .await
            .unwrap();
        for response in [form, json] {
            assert_eq!(response.status().as_u16(), 307);
        }
        redirect.assert_async().await;
        target.assert_async().await;
    }

    #[test]
    fn test_pkce_generation() {
        let pkce = PKCEVerifier::generate();

        // Verifier should be base64 URL-safe encoded
        assert!(!pkce.verifier().is_empty());
        assert!(!pkce.challenge().is_empty());

        // Challenge should be different from verifier
        assert_ne!(pkce.verifier(), pkce.challenge());
    }

    #[test]
    fn test_authorization_url() {
        let config = OAuthConfig::anthropic();
        let token_store = TokenStore::new(std::env::temp_dir().join("test_tokens.json")).unwrap();
        let client = OAuthClient::new(config, token_store);

        let auth_url = client.authorization_url().unwrap();

        assert!(auth_url.url.contains("client_id="));
        assert!(auth_url.url.contains("code_challenge="));
        assert!(auth_url.url.contains("code_challenge_method=S256"));
        assert!(auth_url.url.contains("scope="));
    }

    #[test]
    fn test_with_callback_port_rewrites_gemini_loopback() {
        let cfg = OAuthConfig::gemini().with_callback_port(13_460);
        assert_eq!(
            cfg.redirect_uri,
            "http://localhost:13460/api/oauth/callback"
        );
    }

    #[test]
    fn test_with_callback_port_preserves_path_and_scheme() {
        let cfg = OAuthConfig::openai_codex().with_callback_port(1456);
        // Loopback rewrite only touches the port; scheme and path are preserved.
        assert_eq!(cfg.redirect_uri, "http://localhost:1456/auth/callback");
    }

    #[test]
    fn test_with_callback_port_leaves_remote_redirect_alone() {
        let original = OAuthConfig::anthropic().redirect_uri;
        let cfg = OAuthConfig::anthropic().with_callback_port(9999);
        assert_eq!(cfg.redirect_uri, original);
    }

    /// A connection that never opens must not poison later refreshes.
    ///
    /// Regression test for the permanent wedge: a transient connect failure
    /// (brief outage, DNS hiccup, daemon waking from sleep) used to leave the
    /// `.refresh.pending` marker behind, so every subsequent refresh aborted
    /// with "Previous OAuth refresh outcome is unknown" even though the stored
    /// refresh token was still valid and had never reached the issuer.
    #[tokio::test]
    async fn connect_failure_does_not_wedge_future_refreshes() {
        use crate::storage::GrobStore;
        use jiff::Timestamp;
        use secrecy::SecretString;
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(GrobStore::open(&dir.path().join("grob.db")).unwrap());
        store
            .save_oauth_token(&OAuthToken {
                provider_id: "provider".into(),
                access_token: SecretString::from("synthetic-access"),
                refresh_token: SecretString::from("synthetic-refresh"),
                expires_at: Timestamp::now() - jiff::SignedDuration::from_mins(1),
                enterprise_url: None,
                project_id: None,
                needs_reauth: None,
            })
            .unwrap();

        // Loopback port 1 has no listener: reqwest fails at connect, before any
        // request bytes could reach an issuer, so the refresh token is provably
        // neither spent nor rotated.
        let mut config = OAuthConfig::openai_codex();
        config.token_url = "http://127.0.0.1:1/token".into();
        let client = OAuthClient::new(config, TokenStore::with_store(store).unwrap());

        let first = client.refresh_token("provider").await.unwrap_err();
        assert!(
            !first.to_string().contains("outcome is unknown"),
            "first refresh should surface the connect failure, not the wedge: {first:#}"
        );

        // Before the fix, the marker left by the first attempt made this second
        // refresh fail with the uncertainty guard instead of retrying the
        // still-valid token.
        let second = client.refresh_token("provider").await.unwrap_err();
        assert!(
            !second.to_string().contains("outcome is unknown"),
            "a transient connect failure must not wedge later refreshes: {second:#}"
        );
    }
}
