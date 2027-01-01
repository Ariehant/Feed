//! What a tenant can do with feeds. Runs in the web process.

use std::collections::HashSet;

use feed_crypto::{KeyRing, Token};
use feed_db::{
    TenantTx,
    audit::{self, Actor},
    keystore::KeyError,
};
use feed_fetch::UrlError;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{FromRow, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    adapter::{Kind, Source},
    text::Markup,
    webhook,
};

/// How many recent items a new subscriber gets at once.
const BACKFILL: i32 = 50;
/// The same for all sources together that are added in one go.
const BACKFILL_TOTAL: usize = 1000;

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
    #[error("the source was taken down")]
    TakenDown,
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
    /// `pending`, `healthy`, `degraded`, `down` or `taken_down`.
    pub health: String,
    pub last_error: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_success_at: Option<OffsetDateTime>,
}

/// Settings of a subscription. `None` leaves one as it is.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
pub struct Changes {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub poll_minutes: Option<i32>,
    /// Applies to items delivered from now on.
    #[serde(skip_serializing_if = "Option::is_none")]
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
    let feed = ensure_feed(tx, &source, None)
        .await?
        .ok_or(SubscriptionError::TakenDown)?;
    subscribe(tx, feed, allowlisted).await?;
    backfill(tx, feed, BACKFILL).await?;
    Ok(feed)
}

/// A source to add along with others.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wanted {
    pub source: Source,
    /// Until the feed itself says what it is called. All tenants see it, so it
    /// must not come from one of them.
    pub title: Option<&'static str>,
    pub poll_minutes: Option<i32>,
}

/// What came of adding several sources.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Added {
    pub added: usize,
    /// The tenant had them before.
    pub known: usize,
    /// The plan has no room for them.
    pub left_out: usize,
    /// They may not be fetched.
    pub refused: usize,
}

/// Subscribes to those of `wanted` that are new, in this order, until the plan
/// is full. The audit log says who did it and `from` what.
///
/// # Errors
/// If the database is unavailable. Some sources may have been added then.
pub async fn add_all(
    pool: &PgPool,
    tenant: Uuid,
    wanted: &[Wanted],
    by: Actor,
    from: &[&str],
) -> Result<Added, SubscriptionError> {
    let mut tx = TenantTx::begin(pool, tenant).await?;
    lock(&mut tx).await?;
    let mut have: HashSet<String> = sqlx::query_scalar(
        "SELECT f.url FROM app.subscriptions s JOIN app.feeds f ON f.id = s.feed_id",
    )
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .collect();
    let most: i32 = sqlx::query_scalar(
        "SELECT p.sources FROM app.tenants t JOIN app.plans p ON p.name = t.plan",
    )
    .fetch_one(&mut *tx)
    .await?;
    let room = usize::try_from(most)
        .unwrap_or_default()
        .saturating_sub(have.len());
    let mut new: Vec<&Wanted> = wanted
        .iter()
        .filter(|one| have.insert(one.source.url.clone()))
        .collect();
    let mut result = Added {
        added: new.len().min(room),
        known: wanted.len() - new.len(),
        left_out: new.len().saturating_sub(room),
        refused: 0,
    };
    new.truncate(room);
    // In the same order everywhere, or two tenants adding the same feeds could
    // each wait for the other.
    new.sort_by(|a, b| a.source.url.cmp(&b.source.url));
    let mut feeds = Vec::with_capacity(new.len());
    for one in new {
        let Some(feed) = ensure_feed(&mut tx, &one.source, one.title).await? else {
            result.added -= 1;
            result.refused += 1;
            continue;
        };
        sqlx::query(
            "INSERT INTO app.subscriptions (tenant_id, feed_id, poll_override)
             VALUES ($1, $2, make_interval(mins => $3))",
        )
        .bind(tenant)
        .bind(feed)
        .bind(one.poll_minutes)
        .execute(&mut *tx)
        .await?;
        feeds.push(feed);
    }
    limit_sources(&mut tx).await?;
    if result.added > 0 {
        let details = json!({ "from": from, "count": result.added });
        audit::record(&mut tx, "source.added_several", by, details).await?;
    }
    tx.commit().await?;

    // One by one: this takes a lock on the feed, which a poll that is delivering
    // to the same inbox may hold.
    let each = (BACKFILL_TOTAL / feeds.len().max(1)).clamp(1, 50);
    for feed in feeds {
        let mut tx = TenantTx::begin(pool, tenant).await?;
        backfill(&mut tx, feed, i32::try_from(each).unwrap_or(BACKFILL)).await?;
        tx.commit().await?;
    }
    Ok(result)
}

async fn backfill(tx: &mut TenantTx, feed: Uuid, most: i32) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT app.backfill($1, $2)")
        .bind(feed)
        .bind(most)
        .execute(&mut **tx)
        .await?;
    Ok(())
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
    let feed = ensure_feed(tx, &source, Some(&title))
        .await?
        .ok_or(SubscriptionError::TakenDown)?;
    subscribe(tx, feed, false).await?;
    let secret = webhook::create_secret(tx, ring, feed).await?;
    Ok((feed, secret))
}

/// `None` if the source was taken down.
async fn ensure_feed(
    tx: &mut TenantTx,
    source: &Source,
    title: Option<&str>,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT app.ensure_feed($1, $2, $3, $4, $5)")
        .bind(Uuid::new_v4())
        .bind(&source.url)
        .bind(source.kind.as_str())
        .bind(&source.host)
        .bind(title)
        .fetch_one(&mut **tx)
        .await
}

/// Makes changes to the tenant's sources take turns, or two requests could both
/// take the last place. The same lock as in `app.limit_sources`.
async fn lock(tx: &mut TenantTx) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('app.sources' || $1::text, 0))")
        .bind(tx.tenant())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn subscribe(
    tx: &mut TenantTx,
    feed: Uuid,
    allowlisted: bool,
) -> Result<(), SubscriptionError> {
    lock(tx).await?;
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

/// What the audit log says about a source. Not its address, because that may
/// hold a key, and the log cannot forget.
///
/// # Errors
/// [`SubscriptionError::NotFound`] if the tenant does not have it.
pub async fn describe(
    tx: &mut TenantTx,
    feed: Uuid,
) -> Result<serde_json::Value, SubscriptionError> {
    let (url, title): (String, Option<String>) = sqlx::query_as(
        "SELECT f.url, f.title FROM app.subscriptions s JOIN app.feeds f ON f.id = s.feed_id
         WHERE s.feed_id = $1",
    )
    .bind(feed)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(SubscriptionError::NotFound)?;
    let url = url::Url::parse(&url).ok();
    let host = url.as_ref().and_then(|url| url.host_str());
    Ok(json!({ "id": feed, "host": host, "title": title }))
}
