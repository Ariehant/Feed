//! What a tenant can do with feeds. Runs in the web process.

use feed_crypto::{KeyRing, Token};
use feed_db::{TenantTx, keystore::KeyError};
use feed_fetch::UrlError;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    adapter::{Kind, Source},
    text::Markup,
    webhook,
};

/// How many recent items a new subscriber gets at once.
const BACKFILL: i32 = 50;

#[derive(Debug, thiserror::Error)]
pub enum SubscriptionError {
    #[error(transparent)]
    Url(#[from] UrlError),
    #[error("already subscribed")]
    Exists,
    #[error("the plan has no room for another source")]
    TooMany,
    #[error("polls can be 15 minutes to 24 hours apart")]
    Interval,
    #[error("the name is empty")]
    Name,
    #[error("no such subscription")]
    NotFound,
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, FromRow, Serialize)]
pub struct Subscription {
    pub id: Uuid,
    pub url: String,
    pub adapter: String,
    pub title: Option<String>,
    pub enabled: bool,
    /// Over what the plan includes, or the tenant is paused: nothing arrives.
    pub suspended: bool,
    pub poll_minutes: Option<i32>,
    /// Its items are P1 at once, without being classified.
    pub allowlisted: bool,
    /// `pending`, `healthy`, `degraded` or `down`.
    pub health: String,
    pub last_error: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_success_at: Option<OffsetDateTime>,
}

/// Settings of a subscription. `None` leaves one as it is.
#[derive(Clone, Copy, Debug, Default, Deserialize)]
pub struct Changes {
    pub enabled: Option<bool>,
    pub poll_minutes: Option<i32>,
    /// Applies to items delivered from now on.
    pub allowlisted: Option<bool>,
}

/// # Errors
/// If the database is unavailable.
pub async fn list(tx: &mut TenantTx) -> Result<Vec<Subscription>, SubscriptionError> {
    let found = sqlx::query_as(
        "SELECT f.id, f.url, f.adapter, f.title, s.enabled, s.suspended,
                (extract(epoch FROM s.poll_override) / 60)::int AS poll_minutes, s.allowlisted,
                app.feed_health(f.id) AS health, f.last_error, f.last_success_at
         FROM app.subscriptions s JOIN app.feeds f ON f.id = s.feed_id
         ORDER BY s.created_at, f.id",
    )
    .fetch_all(&mut **tx)
    .await?;
    Ok(found)
}

/// Subscribes to a URL and returns the feed's id. If the pool has the feed
/// already, its recent items are delivered right away.
///
/// # Errors
/// If the URL may not be fetched, the tenant has it already, or the plan is full.
pub async fn add(
    tx: &mut TenantTx,
    url: &str,
    allowlisted: bool,
) -> Result<Uuid, SubscriptionError> {
    let source = Source::parse(url)?;
    let feed = ensure_feed(tx, &source, None).await?;
    subscribe(tx, feed, allowlisted).await?;
    sqlx::query("SELECT app.backfill($1, $2)")
        .bind(feed)
        .bind(BACKFILL)
        .execute(&mut **tx)
        .await?;
    Ok(feed)
}

/// Creates a source that others push to. The key is shown only this once.
///
/// # Errors
/// If the name is empty, or the plan is full.
pub async fn add_webhook(
    tx: &mut TenantTx,
    ring: &KeyRing,
    name: &str,
) -> Result<(Uuid, Token), SubscriptionError> {
    let title = Markup::Text(name.to_owned()).to_title();
    if title.is_empty() {
        return Err(SubscriptionError::Name);
    }
    let source = Source {
        kind: Kind::Webhook,
        url: format!("webhook:{}", Uuid::new_v4()),
        host: "webhook".to_owned(),
    };
    let feed = ensure_feed(tx, &source, Some(&title)).await?;
    subscribe(tx, feed, false).await?;
    let secret = webhook::create_secret(tx, ring, feed).await?;
    Ok((feed, secret))
}

async fn ensure_feed(
    tx: &mut TenantTx,
    source: &Source,
    title: Option<&str>,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar("SELECT app.ensure_feed($1, $2, $3, $4, $5)")
        .bind(Uuid::new_v4())
        .bind(&source.url)
        .bind(source.kind.as_str())
        .bind(&source.host)
        .bind(title)
        .fetch_one(&mut **tx)
        .await
}

async fn subscribe(
    tx: &mut TenantTx,
    feed: Uuid,
    allowlisted: bool,
) -> Result<(), SubscriptionError> {
    // The same lock as in app.limit_sources, or two requests could both take the
    // last place.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('app.sources' || $1::text, 0))")
        .bind(tx.tenant())
        .execute(&mut **tx)
        .await?;
    let added = sqlx::query(
        "INSERT INTO app.subscriptions (tenant_id, feed_id, allowlisted) VALUES ($1, $2, $3)
         ON CONFLICT DO NOTHING",
    )
    .bind(tx.tenant())
    .bind(feed)
    .bind(allowlisted)
    .execute(&mut **tx)
    .await?;
    if added.rows_affected() == 0 {
        return Err(SubscriptionError::Exists);
    }
    // Those that are switched off count too, or there would be no end to them.
    let full: bool = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM app.subscriptions) > p.sources
         FROM app.tenants t JOIN app.plans p ON p.name = t.plan",
    )
    .fetch_one(&mut **tx)
    .await?;
    if full {
        return Err(SubscriptionError::TooMany);
    }
    limit_sources(tx).await
}

/// Decides anew which sources run, after any of them changed.
async fn limit_sources(tx: &mut TenantTx) -> Result<(), SubscriptionError> {
    sqlx::query("SELECT app.limit_own_sources()")
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Changes the settings of a subscription.
///
/// # Errors
/// If there is no such subscription, or the interval is out of range.
pub async fn update(
    tx: &mut TenantTx,
    feed: Uuid,
    changes: Changes,
) -> Result<(), SubscriptionError> {
    if changes
        .poll_minutes
        .is_some_and(|minutes| !(15..=24 * 60).contains(&minutes))
    {
        return Err(SubscriptionError::Interval);
    }
    let updated = sqlx::query(
        "UPDATE app.subscriptions SET enabled = coalesce($2, enabled),
             poll_override = coalesce(make_interval(mins => $3), poll_override),
             allowlisted = coalesce($4, allowlisted)
         WHERE feed_id = $1",
    )
    .bind(feed)
    .bind(changes.enabled)
    .bind(changes.poll_minutes)
    .bind(changes.allowlisted)
    .execute(&mut **tx)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(SubscriptionError::NotFound);
    }
    limit_sources(tx).await
}

/// Ends a subscription. Items already delivered stay. A webhook stops working.
///
/// # Errors
/// If there is no such subscription.
pub async fn remove(tx: &mut TenantTx, feed: Uuid) -> Result<(), SubscriptionError> {
    sqlx::query("DELETE FROM app.webhooks WHERE feed_id = $1")
        .bind(feed)
        .execute(&mut **tx)
        .await?;
    let removed = sqlx::query("DELETE FROM app.subscriptions WHERE feed_id = $1")
        .bind(feed)
        .execute(&mut **tx)
        .await?;
    if removed.rows_affected() == 0 {
        return Err(SubscriptionError::NotFound);
    }
    limit_sources(tx).await
}
