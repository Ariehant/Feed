//! What a tenant can set: keywords, and a model of their own. Runs in the web
//! process.

use feed_crypto::{KeyRing, Purpose};
use feed_db::{
    TenantTx,
    keystore::{self, KeyError},
};
use feed_fetch::UrlError;
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use sqlx::FromRow;

const MAX_KEYWORDS: usize = 100;
/// More P1 items a day than this, and P1 stops meaning anything.
const P1_PER_DAY: i64 = 15;

#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    #[error("up to 100 keywords of 2 to 64 letters and digits")]
    Keywords,
    #[error("the endpoint must be a public https URL")]
    Endpoint,
    #[error("the model name is empty or too long")]
    Model,
    #[error("this is not an API key")]
    ApiKey,
    #[error("the plan does not include an own model")]
    Plan,
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

impl From<UrlError> for SettingsError {
    fn from(_: UrlError) -> Self {
        Self::Endpoint
    }
}

#[derive(Debug, Serialize)]
pub struct Policy {
    /// In lower case.
    pub keywords: Vec<String>,
    /// P1 items of the last 24 hours.
    pub p1_last_day: i64,
    /// There are so many that the policy should be narrower.
    pub too_many_p1: bool,
}

#[derive(Debug, Serialize)]
pub struct ModelStatus {
    /// Whether the plan allows an own model.
    pub own_allowed: bool,
    pub own: Option<OwnModel>,
    /// Of either model. Starts over at midnight UTC.
    pub calls_today: i32,
    pub daily_quota: i32,
}

/// The key is write-only.
#[derive(Debug, FromRow, Serialize)]
pub struct OwnModel {
    pub endpoint: String,
    pub model: String,
    /// What went wrong with the last call, if anything did.
    pub last_error: Option<String>,
}

/// # Errors
/// If the database is unavailable.
pub async fn policy(tx: &mut TenantTx) -> Result<Policy, SettingsError> {
    let p1_last_day: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app.tenant_items
         WHERE filed IN (true, false) AND priority = 1 AND delivered_at > now() - interval '1 day'",
    )
    .fetch_one(&mut **tx)
    .await?;
    Ok(Policy {
        keywords: policy_keywords(tx).await?,
        p1_last_day,
        too_many_p1: p1_last_day > P1_PER_DAY,
    })
}

/// How a list of keywords differs from the one before.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Changed {
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

/// Replaces the keywords. They apply to items scored from now on. Returns what
/// is different, if anything is.
///
/// # Errors
/// If there are too many, or one is too short or too long.
pub async fn set_keywords(
    tx: &mut TenantTx,
    keywords: &[String],
) -> Result<Option<Changed>, SettingsError> {
    let mut clean: Vec<String> = keywords
        .iter()
        .map(|keyword| feed_ingest::tidy(keyword, usize::MAX).to_lowercase())
        .collect();
    clean.sort_unstable();
    clean.dedup();
    let fits = |keyword: &String| {
        let significant = keyword.chars().filter(|c| c.is_alphanumeric()).count();
        significant >= 2 && keyword.chars().count() <= 64
    };
    if clean.len() > MAX_KEYWORDS || !clean.iter().all(fits) {
        return Err(SettingsError::Keywords);
    }
    let before = policy_keywords(tx).await?;
    let without = |all: &[String], other: &[String]| -> Vec<String> {
        let only = all.iter().filter(|word| !other.contains(word));
        only.cloned().collect()
    };
    let changed = Changed {
        added: without(&clean, &before),
        removed: without(&before, &clean),
    };
    sqlx::query(
        "INSERT INTO app.policies (tenant_id, keywords) VALUES ($1, $2)
         ON CONFLICT (tenant_id) DO UPDATE SET keywords = EXCLUDED.keywords",
    )
    .bind(tx.tenant())
    .bind(clean)
    .execute(&mut **tx)
    .await?;
    let same = changed.added.is_empty() && changed.removed.is_empty();
    Ok((!same).then_some(changed))
}

async fn policy_keywords(tx: &mut TenantTx) -> Result<Vec<String>, sqlx::Error> {
    let found = sqlx::query_scalar("SELECT keywords FROM app.policies")
        .fetch_optional(&mut **tx)
        .await?;
    Ok(found.unwrap_or_default())
}

/// # Errors
/// If the database is unavailable.
pub async fn model(tx: &mut TenantTx) -> Result<ModelStatus, SettingsError> {
    let (own_allowed, daily_quota): (bool, i32) =
        sqlx::query_as("SELECT plan <> 'free', app.model_quota(plan) FROM app.tenants")
            .fetch_one(&mut **tx)
            .await?;
    let calls: Option<i32> =
        sqlx::query_scalar("SELECT calls FROM app.model_usage WHERE day = app.today()")
            .fetch_optional(&mut **tx)
            .await?;
    let own = sqlx::query_as("SELECT endpoint, model, last_error FROM app.model_settings")
        .fetch_optional(&mut **tx)
        .await?;
    Ok(ModelStatus {
        own_allowed,
        own,
        calls_today: calls.unwrap_or_default(),
        daily_quota,
    })
}

/// Has the tenant's items classified by a model of their own from now on.
///
/// # Errors
/// If the plan does not include that, or a value cannot be right.
pub async fn set_model(
    tx: &mut TenantTx,
    ring: &KeyRing,
    endpoint: &str,
    name: &str,
    key: &SecretString,
) -> Result<(), SettingsError> {
    if !model(tx).await?.own_allowed {
        return Err(SettingsError::Plan);
    }
    // The worker checks again on every call, and also where the name leads.
    let endpoint = feed_fetch::parse_url(endpoint)?;
    if endpoint.scheme() != "https" {
        return Err(SettingsError::Endpoint);
    }
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 200 || name.chars().any(char::is_control) {
        return Err(SettingsError::Model);
    }
    let key = key.expose_secret().trim();
    if key.is_empty() || key.len() > 500 || !key.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(SettingsError::ApiKey);
    }
    let sealed = keystore::seal(tx, ring, Purpose::ModelKey, key.as_bytes()).await?;
    // Replaced as a whole: an upsert would need permission to read the old key.
    remove_model(tx).await?;
    sqlx::query(
        "INSERT INTO app.model_settings (tenant_id, endpoint, model, api_key)
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(tx.tenant())
    .bind(endpoint.as_str())
    .bind(name)
    .bind(sealed)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Returns to the shared model and forgets the key. Returns whether there was one.
///
/// # Errors
/// If the database is unavailable.
pub async fn remove_model(tx: &mut TenantTx) -> Result<bool, SettingsError> {
    let removed = sqlx::query("DELETE FROM app.model_settings")
        .execute(&mut **tx)
        .await?;
    Ok(removed.rows_affected() > 0)
}
