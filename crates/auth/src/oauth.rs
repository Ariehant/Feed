//! Sign-in with GitHub and Google (authorization code flow with PKCE).

use std::str::FromStr;

use data_encoding::BASE64URL_NOPAD;
use feed_crypto::{Token, hash_credential};
use feed_db::{TenantTx, audit};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use url::Url;
use uuid::Uuid;

use crate::{Auth, AuthError, Client, SignedIn, account, normalise_email, session};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderKind {
    GitHub,
    Google,
}

impl ProviderKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::Google => "google",
        }
    }
}

impl FromStr for ProviderKind {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "github" => Ok(Self::GitHub),
            "google" => Ok(Self::Google),
            _ => Err("unknown provider"),
        }
    }
}

/// A provider this deployment has credentials for.
pub struct Provider {
    pub kind: ProviderKind,
    pub client_id: String,
    pub client_secret: SecretString,
    pub authorize_url: String,
    pub token_url: String,
    /// Base for GitHub's REST API, or Google's userinfo endpoint.
    pub profile_url: String,
}

impl Provider {
    #[must_use]
    pub fn new(kind: ProviderKind, client_id: String, client_secret: SecretString) -> Self {
        let (authorize_url, token_url, profile_url) = match kind {
            ProviderKind::GitHub => (
                "https://github.com/login/oauth/authorize",
                "https://github.com/login/oauth/access_token",
                "https://api.github.com",
            ),
            ProviderKind::Google => (
                "https://accounts.google.com/o/oauth2/v2/auth",
                "https://oauth2.googleapis.com/token",
                "https://openidconnect.googleapis.com/v1/userinfo",
            ),
        };
        Self {
            kind,
            client_id,
            client_secret,
            authorize_url: authorize_url.to_owned(),
            token_url: token_url.to_owned(),
            profile_url: profile_url.to_owned(),
        }
    }
}

/// Kept in a cookie between redirecting to the provider and coming back. It ties
/// the callback to the browser that started the flow.
pub struct Flow {
    state: String,
    verifier: String,
}

impl Flow {
    #[must_use]
    pub fn to_cookie(&self) -> String {
        format!("{}.{}", self.state, self.verifier)
    }

    #[must_use]
    pub fn from_cookie(value: &str) -> Option<Self> {
        let (state, verifier) = value.split_once('.')?;
        Some(Self {
            state: state.to_owned(),
            verifier: verifier.to_owned(),
        })
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
struct GitHubUser {
    id: u64,
}

#[derive(Deserialize)]
struct GitHubEmail {
    email: String,
    primary: bool,
    verified: bool,
}

#[derive(Deserialize)]
struct GoogleUser {
    sub: String,
    email: Option<String>,
    #[serde(default)]
    email_verified: bool,
}

struct Profile {
    subject: String,
    /// Only if the provider vouches for it.
    verified_email: Option<String>,
}

impl Auth {
    /// The provider's consent page, and the flow to keep in a cookie meanwhile.
    ///
    /// # Errors
    /// If the provider is misconfigured.
    pub fn begin_oauth(&self, provider: &Provider) -> Result<(Url, Flow), AuthError> {
        let flow = Flow {
            state: Token::generate().as_str().to_owned(),
            verifier: Token::generate().as_str().to_owned(),
        };
        let challenge = BASE64URL_NOPAD.encode(&hash_credential(&flow.verifier));
        let mut url =
            Url::parse(&provider.authorize_url).map_err(|e| AuthError::Internal(e.into()))?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &provider.client_id)
            .append_pair("redirect_uri", &self.callback_url(provider.kind))
            .append_pair("state", &flow.state)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair(
                "scope",
                match provider.kind {
                    ProviderKind::GitHub => "user:email",
                    ProviderKind::Google => "openid email",
                },
            );
        Ok((url, flow))
    }

    /// Completes the flow and signs in, creating or linking an account by the
    /// email address the provider has verified.
    ///
    /// # Errors
    /// [`AuthError::Token`] if the callback does not belong to `flow`, or
    /// [`AuthError::Provider`].
    pub async fn finish_oauth(
        &self,
        provider: &Provider,
        flow: &Flow,
        state: &str,
        code: &str,
        client: &Client,
    ) -> Result<SignedIn, AuthError> {
        // Compares hashes, which makes the timing of the comparison useless.
        if hash_credential(state) != hash_credential(&flow.state) {
            return Err(AuthError::Token);
        }
        let profile = self.fetch_profile(provider, flow, code).await?;
        let (mut tx, user) = self.account_for(provider.kind, &profile, client).await?;
        let method = provider.kind.as_str();
        let signed_in = session::start_session(&mut tx, user, client, method).await?;
        tx.commit().await?;
        Ok(signed_in)
    }

    async fn account_for(
        &self,
        kind: ProviderKind,
        profile: &Profile,
        client: &Client,
    ) -> Result<(TenantTx, Uuid), AuthError> {
        let known: Option<Uuid> = sqlx::query_scalar("SELECT app.tenant_for_oauth($1, $2)")
            .bind(kind.as_str())
            .bind(&profile.subject)
            .fetch_one(&self.pool)
            .await?;
        if let Some(tenant) = known {
            let mut tx = TenantTx::begin(&self.pool, tenant).await?;
            let user = sqlx::query_scalar(
                "SELECT user_id FROM app.oauth_identities WHERE provider = $1 AND subject = $2",
            )
            .bind(kind.as_str())
            .bind(&profile.subject)
            .fetch_one(&mut *tx)
            .await?;
            return Ok((tx, user));
        }

        let email = profile
            .verified_email
            .as_deref()
            .ok_or_else(|| AuthError::Provider("no verified email address".to_owned()))?;
        let email = normalise_email(email)?;
        let ((mut tx, user), action) = match self.tenant_for_email(&email).await? {
            Some(tenant) => (
                self.link_existing(tenant, &email).await?,
                "account.provider_linked",
            ),
            None => (self.create_account(&email, true).await?, "account.created"),
        };
        sqlx::query(
            "INSERT INTO app.oauth_identities (provider, subject, tenant_id, user_id)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(kind.as_str())
        .bind(&profile.subject)
        .bind(tx.tenant())
        .bind(user)
        .execute(&mut *tx)
        .await?;
        let details = json!({ "method": kind.as_str() });
        audit::record(&mut tx, action, client.acting_as(user), details).await?;
        Ok((tx, user))
    }

    /// The provider has proven that the caller owns `email`. If the account was
    /// never verified, whoever started it had not proven that, so their pending
    /// links, and the password that comes with them, are voided.
    async fn link_existing(
        &self,
        tenant: Uuid,
        email: &str,
    ) -> Result<(TenantTx, Uuid), AuthError> {
        let mut tx = TenantTx::begin(&self.pool, tenant).await?;
        let user: Uuid = sqlx::query_scalar("SELECT id FROM app.users WHERE email = $1")
            .bind(email)
            .fetch_one(&mut *tx)
            .await?;
        let was_unverified = sqlx::query(
            "UPDATE app.users SET verified_at = now() WHERE id = $1 AND verified_at IS NULL",
        )
        .bind(user)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;
        if was_unverified {
            account::delete_tokens(&mut tx, user).await?;
        }
        Ok((tx, user))
    }

    async fn fetch_profile(
        &self,
        provider: &Provider,
        flow: &Flow,
        code: &str,
    ) -> Result<Profile, AuthError> {
        let form = [
            ("grant_type", "authorization_code"),
            ("client_id", &provider.client_id),
            ("client_secret", provider.client_secret.expose_secret()),
            ("code", code),
            ("code_verifier", &flow.verifier),
            ("redirect_uri", &self.callback_url(provider.kind)),
        ];
        let token: TokenResponse = fetch(self.http.post(&provider.token_url).form(&form)).await?;
        let get = |url: &str| fetch_as(&self.http, url, &token.access_token);
        match provider.kind {
            ProviderKind::GitHub => {
                let user: GitHubUser =
                    fetch(get(&format!("{}/user", provider.profile_url))).await?;
                let emails: Vec<GitHubEmail> =
                    fetch(get(&format!("{}/user/emails", provider.profile_url))).await?;
                Ok(Profile {
                    subject: user.id.to_string(),
                    verified_email: emails
                        .into_iter()
                        .find(|entry| entry.primary && entry.verified)
                        .map(|entry| entry.email),
                })
            }
            ProviderKind::Google => {
                let user: GoogleUser = fetch(get(&provider.profile_url)).await?;
                Ok(Profile {
                    subject: user.sub,
                    verified_email: user.email.filter(|_| user.email_verified),
                })
            }
        }
    }

    /// Must be registered with the provider, character for character.
    fn callback_url(&self, kind: ProviderKind) -> String {
        let mut url = self.public_url.clone();
        url.set_path(&format!("/api/auth/oauth/{}/callback", kind.as_str()));
        url.into()
    }
}

fn fetch_as(http: &reqwest::Client, url: &str, access_token: &str) -> reqwest::RequestBuilder {
    http.get(url).bearer_auth(access_token)
}

async fn fetch<T: DeserializeOwned>(request: reqwest::RequestBuilder) -> Result<T, AuthError> {
    let result = async {
        request
            .header("Accept", "application/json")
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
    };
    result
        .await
        .map_err(|error: reqwest::Error| AuthError::Provider(error.to_string()))
}
