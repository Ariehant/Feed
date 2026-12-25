//! What a tenant can do with feeds. Runs in the web process.

use feed_crypto::{KeyRing, Token};
use feed_db::{TenantTx, keystore::KeyError};
use feed_fetch::UrlError;
use serde::Serialize;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    adapter::{Kind, Source},
    text::Markup,
    webhook,
};

/// The most any plan allows. Limits per plan come with billing.
const MAX_SUBSCRIPTIONS: i64 = 500;
/// How many recent items a new subscriber gets at once.
const BACKFILL: i32 = 50;
const INBOX_PAGE: i64 = 50;

#[derive(Debug, thiserror::Error)]
pub enum SubscriptionError {
    #[error(transparent)]
    Url(#[from] UrlError),
    #[error("already subscribed")]
    Exists,
    #[error("too many subscriptions")]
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
    pub poll_minutes: Option<i32>,
    /// `pending`, `healthy`, `degraded` or `down`.
    pub health: String,
    pub last_error: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_success_at: Option<OffsetDateTime>,
}

#[derive(Debug, FromRow, Serialize)]
pub struct InboxItem {
    pub id: Uuid,
    pub feed_id: Uuid,
    pub url: Option<String>,
    pub title: String,
    /// Plain text. It may contain `<`, so escape it.
    pub body: String,
    pub duplicate_of: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub published_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub delivered_at: OffsetDateTime,
}

/// # Errors
/// If the database is unavailable.
pub async fn list(tx: &mut TenantTx) -> Result<Vec<Subscription>, SubscriptionError> {
    let found = sqlx::query_as(
        "SELECT f.id, f.url, f.adapter, f.title, s.enabled,
                (extract(epoch FROM s.poll_override) / 60)::int AS poll_minutes,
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
/// If the URL may not be fetched, or the tenant has it or too many already.
pub async fn add(tx: &mut TenantTx, url: &str) -> Result<Uuid, SubscriptionError> {
    let source = Source::parse(url)?;
    let feed = ensure_feed(tx, &source, None).await?;
    subscribe(tx, feed).await?;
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
/// If the name is empty, or the tenant has too many subscriptions.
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
    subscribe(tx, feed).await?;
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

async fn subscribe(tx: &mut TenantTx, feed: Uuid) -> Result<(), SubscriptionError> {
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM app.subscriptions")
        .fetch_one(&mut **tx)
        .await?;
    if count >= MAX_SUBSCRIPTIONS {
        return Err(SubscriptionError::TooMany);
    }
    let added = sqlx::query(
        "INSERT INTO app.subscriptions (tenant_id, feed_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(tx.tenant())
    .bind(feed)
    .execute(&mut **tx)
    .await?;
    if added.rows_affected() == 0 {
        return Err(SubscriptionError::Exists);
    }
    Ok(())
}

/// Pauses or resumes a subscription and sets how often it is polled. `None`
/// leaves a setting as it is.
///
/// # Errors
/// If there is no such subscription, or the interval is out of range.
pub async fn update(
    tx: &mut TenantTx,
    feed: Uuid,
    enabled: Option<bool>,
    poll_minutes: Option<i32>,
) -> Result<(), SubscriptionError> {
    if poll_minutes.is_some_and(|minutes| !(15..=24 * 60).contains(&minutes)) {
        return Err(SubscriptionError::Interval);
    }
    let updated = sqlx::query(
        "UPDATE app.subscriptions SET enabled = coalesce($2, enabled),
             poll_override = coalesce(make_interval(mins => $3), poll_override)
         WHERE feed_id = $1",
    )
    .bind(feed)
    .bind(enabled)
    .bind(poll_minutes)
    .execute(&mut **tx)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(SubscriptionError::NotFound);
    }
    Ok(())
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
    Ok(())
}

/// The newest items.
///
/// # Errors
/// If the database is unavailable.
pub async fn inbox(tx: &mut TenantTx) -> Result<Vec<InboxItem>, SubscriptionError> {
    let items = sqlx::query_as(
        "SELECT i.id, t.feed_id, i.url, i.title, i.body_clean AS body, t.duplicate_of,
                i.published_at, t.delivered_at
         FROM app.tenant_items t JOIN app.items i ON i.id = t.item_id
         ORDER BY t.delivered_at DESC, i.published_at DESC NULLS LAST, i.id LIMIT $1",
    )
    .bind(INBOX_PAGE)
    .fetch_all(&mut **tx)
    .await?;
    Ok(items)
}
