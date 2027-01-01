//! How a tenant wants to be notified. Runs in the web process, which can store
//! an address but not read one back.

use data_encoding::BASE32_NOPAD;
use feed_crypto::{KeyRing, Token};
use feed_db::{
    TenantTx,
    keystore::{self, KeyError},
};
use feed_fetch::UrlError;
use serde::Serialize;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Channel, Webhook};

#[derive(Debug, thiserror::Error)]
pub enum PushError {
    #[error("the address must be a public https URL")]
    Address,
    #[error("no such time zone, or the hour is not 0 to 23")]
    Schedule,
    #[error("the plan does not include this kind of push")]
    Plan,
    #[error("no such channel")]
    NotFound,
    #[error("there was a test a moment ago")]
    TooSoon,
    #[error("no randomness: {0}")]
    Random(#[from] getrandom::Error),
    #[error("an address does not encode: {0}")]
    Encoding(#[from] serde_json::Error),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

impl From<UrlError> for PushError {
    fn from(_: UrlError) -> Self {
        Self::Address
    }
}

#[derive(Debug, Serialize)]
pub struct Push {
    /// What the plan includes.
    pub allowed: Vec<String>,
    pub ntfy: Option<Status>,
    pub webhook: Option<Status>,
    pub email: EmailStatus,
    /// Missing until something was set up.
    pub schedule: Option<Schedule>,
}

#[derive(Debug, FromRow, Serialize)]
pub struct Status {
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_success_at: Option<OffsetDateTime>,
    /// What went wrong with the last attempt, if anything did.
    pub last_error: Option<String>,
}

#[derive(Debug, FromRow, Serialize)]
pub struct EmailStatus {
    /// Whether the user asking gets email.
    pub mine: bool,
    /// How many members do.
    pub members: i64,
}

#[derive(Debug, FromRow, Serialize)]
pub struct Schedule {
    pub time_zone: String,
    pub hour: i16,
    #[serde(with = "time::serde::rfc3339")]
    pub next_daily_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub next_weekly_at: OffsetDateTime,
}

/// # Errors
/// If the database is unavailable.
pub async fn push(tx: &mut TenantTx, user: Uuid) -> Result<Push, PushError> {
    let email = sqlx::query_as(
        "SELECT coalesce(bool_or(push_email) FILTER (WHERE id = $1), false) AS mine,
                count(*) FILTER (WHERE push_email) AS members
         FROM app.users WHERE verified_at IS NOT NULL",
    )
    .bind(user)
    .fetch_one(&mut **tx)
    .await?;
    let schedule = sqlx::query_as(
        "SELECT time_zone, hour, next_daily_at, next_weekly_at FROM app.push_schedule",
    )
    .fetch_optional(&mut **tx)
    .await?;
    Ok(Push {
        allowed: allowed(tx).await?,
        ntfy: status(tx, Channel::Ntfy).await?,
        webhook: status(tx, Channel::Webhook).await?,
        email,
        schedule,
    })
}

async fn allowed(tx: &mut TenantTx) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT p.push FROM app.tenants t JOIN app.plans p ON p.name = t.plan")
        .fetch_one(&mut **tx)
        .await
}

async fn status(tx: &mut TenantTx, channel: Channel) -> Result<Option<Status>, sqlx::Error> {
    sqlx::query_as(
        "SELECT created_at, last_success_at, last_error FROM app.push_channels WHERE kind = $1",
    )
    .bind(channel)
    .fetch_optional(&mut **tx)
    .await
}

/// Creates the tenant's ntfy topic and returns its name, the only time that is
/// possible. One that existed before gets nothing any more.
///
/// # Errors
/// If the plan does not include it.
pub async fn create_topic(tx: &mut TenantTx, ring: &KeyRing) -> Result<String, PushError> {
    // Whoever knows the name can read along. 120 bits, in letters that can be
    // typed into a phone.
    let mut random = [0; 15];
    getrandom::fill(&mut random)?;
    let topic = format!("feed-{}", BASE32_NOPAD.encode(&random).to_lowercase());
    store(tx, ring, Channel::Ntfy, topic.as_bytes()).await?;
    Ok(topic)
}

/// Sends notifications to `url` from now on. Returns the key they are signed
/// with, the only time that is possible.
///
/// # Errors
/// If the plan does not include it, or the address is not a public https URL.
pub async fn set_webhook(
    tx: &mut TenantTx,
    ring: &KeyRing,
    url: &str,
) -> Result<String, PushError> {
    let url = feed_fetch::parse_url(url)?;
    if url.scheme() != "https" {
        return Err(PushError::Address);
    }
    let secret = Token::generate().as_str().to_owned();
    let webhook = Webhook {
        url: url.into(),
        secret: secret.clone(),
    };
    let plaintext = zeroize::Zeroizing::new(serde_json::to_vec(&webhook)?);
    store(tx, ring, Channel::Webhook, &plaintext).await?;
    Ok(secret)
}

async fn store(
    tx: &mut TenantTx,
    ring: &KeyRing,
    channel: Channel,
    address: &[u8],
) -> Result<(), PushError> {
    check_plan(tx, channel).await?;
    let sealed = keystore::seal(tx, ring, channel.purpose(), address).await?;
    // Not an upsert: that needs the permission to read what is there.
    remove(tx, channel).await?;
    sqlx::query("INSERT INTO app.push_channels (tenant_id, kind, address) VALUES ($1, $2, $3)")
        .bind(tx.tenant())
        .bind(channel)
        .bind(sealed)
        .execute(&mut **tx)
        .await?;
    ensure_schedule(tx).await
}

async fn check_plan(tx: &mut TenantTx, channel: Channel) -> Result<(), PushError> {
    let allowed = allowed(tx).await?;
    if allowed.iter().any(|kind| *kind == channel.to_string()) {
        Ok(())
    } else {
        Err(PushError::Plan)
    }
}

async fn ensure_schedule(tx: &mut TenantTx) -> Result<(), PushError> {
    sqlx::query(
        "INSERT INTO app.push_schedule (tenant_id, next_daily_at, next_weekly_at)
         VALUES ($1, app.next_digest('UTC', 8, false), app.next_digest('UTC', 8, true))
         ON CONFLICT (tenant_id) DO NOTHING",
    )
    .bind(tx.tenant())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Forgets a channel's address. Returns whether there was one.
///
/// # Errors
/// If the database is unavailable.
pub async fn remove(tx: &mut TenantTx, channel: Channel) -> Result<bool, PushError> {
    let removed = sqlx::query("DELETE FROM app.push_channels WHERE tenant_id = $1 AND kind = $2")
        .bind(tx.tenant())
        .bind(channel)
        .execute(&mut **tx)
        .await?;
    Ok(removed.rows_affected() > 0)
}

/// Whether `user` gets notifications by email. Each member decides that for
/// themselves.
///
/// # Errors
/// If the plan does not include it.
pub async fn set_email(tx: &mut TenantTx, user: Uuid, on: bool) -> Result<bool, PushError> {
    if on {
        check_plan(tx, Channel::Email).await?;
        ensure_schedule(tx).await?;
    }
    let changed =
        sqlx::query("UPDATE app.users SET push_email = $2 WHERE id = $1 AND push_email <> $2")
            .bind(user)
            .bind(on)
            .execute(&mut **tx)
            .await?;
    Ok(changed.rows_affected() > 0)
}

/// What browsers call some time zones, which Debian's tzdata does not know any
/// more, and their names today according to IANA.
pub const FORMER_ZONES: [(&str, &str); 18] = [
    ("Africa/Asmera", "Africa/Nairobi"),
    ("America/Buenos_Aires", "America/Argentina/Buenos_Aires"),
    ("America/Catamarca", "America/Argentina/Catamarca"),
    ("America/Cordoba", "America/Argentina/Cordoba"),
    ("America/Godthab", "America/Nuuk"),
    ("America/Indianapolis", "America/Indiana/Indianapolis"),
    ("America/Jujuy", "America/Argentina/Jujuy"),
    ("America/Louisville", "America/Kentucky/Louisville"),
    ("America/Mendoza", "America/Argentina/Mendoza"),
    ("Asia/Calcutta", "Asia/Kolkata"),
    ("Asia/Katmandu", "Asia/Kathmandu"),
    ("Asia/Rangoon", "Asia/Yangon"),
    ("Asia/Saigon", "Asia/Ho_Chi_Minh"),
    ("Atlantic/Faeroe", "Atlantic/Faroe"),
    ("Europe/Kiev", "Europe/Kyiv"),
    ("Pacific/Enderbury", "Pacific/Kanton"),
    ("Pacific/Ponape", "Pacific/Guadalcanal"),
    ("Pacific/Truk", "Pacific/Port_Moresby"),
];

/// Sets when the digests are sent: at that hour, there. The weekly one on Mondays.
///
/// # Errors
/// If there is no such time zone or hour.
pub async fn set_schedule(
    tx: &mut TenantTx,
    time_zone: &str,
    hour: i16,
) -> Result<bool, PushError> {
    let time_zone = FORMER_ZONES
        .iter()
        .find(|(former, _)| *former == time_zone)
        .map_or(time_zone, |(_, name)| name);
    // Postgres takes more than names, and what it takes now it might not later.
    let known: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM pg_timezone_names WHERE name = $1)")
            .bind(time_zone)
            .fetch_one(&mut **tx)
            .await?;
    if !known || !(0..=23).contains(&hour) {
        return Err(PushError::Schedule);
    }
    let changed = sqlx::query(
        "INSERT INTO app.push_schedule AS s (tenant_id, time_zone, hour, next_daily_at, next_weekly_at)
         VALUES ($1, $2, $3, app.next_digest($2, $3, false), app.next_digest($2, $3, true))
         ON CONFLICT (tenant_id) DO UPDATE SET time_zone = EXCLUDED.time_zone, hour = EXCLUDED.hour,
             next_daily_at = EXCLUDED.next_daily_at, next_weekly_at = EXCLUDED.next_weekly_at
             WHERE (s.time_zone, s.hour) <> (EXCLUDED.time_zone, EXCLUDED.hour)",
    )
    .bind(tx.tenant())
    .bind(time_zone)
    .bind(hour)
    .execute(&mut **tx)
    .await?;
    Ok(changed.rows_affected() > 0)
}

/// Sends a test over a channel.
///
/// # Errors
/// If there is no such channel, or a test was sent a moment ago.
pub async fn test(tx: &mut TenantTx, channel: Channel) -> Result<(), PushError> {
    if status(tx, channel).await?.is_none() {
        return Err(PushError::NotFound);
    }
    check_plan(tx, channel).await?;
    let queued: bool = sqlx::query_scalar("SELECT app.test_push($1)")
        .bind(channel)
        .fetch_one(&mut **tx)
        .await?;
    if queued {
        Ok(())
    } else {
        Err(PushError::TooSoon)
    }
}
