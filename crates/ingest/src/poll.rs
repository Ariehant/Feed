//! Polls feeds that are due.

use std::{sync::Arc, time::Duration};

use feed_fetch::{FetchError, Fetched, Outcome, UrlError, Validators};
use sqlx::{FromRow, PgConnection};
use time::OffsetDateTime;
use tokio::{sync::watch, task::JoinSet, time::sleep};
use uuid::Uuid;

use crate::{
    Ingest, IngestError,
    adapter::{Document, Kind, ParseError, fetch_url},
    text::Markup,
};

/// Polls in progress at the same time. Mostly they wait, and some servers let them
/// wait as long as they can. What takes memory has limits of its own.
const SLOTS: usize = 48;
/// A feed that is being polled is left alone by others for this long.
const LEASE_SECONDS: f64 = 300.0;
/// Must end well before the lease does.
const POLL_DEADLINE: Duration = Duration::from_mins(4);
const IDLE: Duration = Duration::from_secs(1);
const DATABASE_DOWN: Duration = Duration::from_secs(10);
/// After a failure of our own.
const RETRY_SECONDS: f64 = 60.0;
/// When a feed had more new entries than are handled in one go.
const LEFTOVER_SECONDS: f64 = 60.0;
const DAY_SECONDS: f64 = 86_400.0;

/// A feed this process may poll.
#[derive(FromRow)]
pub struct Claim {
    id: Uuid,
    url: String,
    adapter: String,
    etag: Option<String>,
    last_modified: Option<String>,
    body_hash: Option<Vec<u8>>,
    last_success_at: Option<OffsetDateTime>,
    fail_count: i32,
}

/// The feed's fault: recorded, shown to subscribers, retried ever more rarely.
#[derive(Debug, thiserror::Error)]
enum PollError {
    #[error(transparent)]
    Fetch(#[from] FetchError),
    #[error(transparent)]
    Parse(#[from] ParseError),
    /// It was read, but cannot be saved.
    #[error("the document cannot be saved")]
    Unusable,
    #[error("the limit for today is reached")]
    Budget,
}

impl PollError {
    /// What subscribers see. A blocked address looks like an unknown name, or
    /// this would reveal which internal names exist.
    fn code(&self) -> String {
        let code = match self {
            Self::Parse(error) => error.code(),
            Self::Unusable => "unusable",
            Self::Budget => "too_many_items",
            Self::Fetch(error) => match error {
                FetchError::Status { status, .. } => return format!("http_{status}"),
                FetchError::Dns | FetchError::Blocked | FetchError::Transport(_) => "unreachable",
                FetchError::Url(_) | FetchError::Downgrade => "not_allowed",
                FetchError::Redirects | FetchError::RedirectTarget => "bad_redirect",
                FetchError::ContentType => "not_a_feed",
                FetchError::TooLarge => "too_large",
                FetchError::Encoding => "bad_encoding",
                FetchError::Timeout => "timeout",
            },
        };
        code.to_owned()
    }

    fn retry_after(&self) -> f64 {
        match self {
            Self::Fetch(FetchError::Status {
                retry_after: Some(wait),
                ..
            }) => wait.as_secs_f64(),
            _ => 0.0,
        }
    }
}

struct Changed {
    title: Option<Markup>,
    document: Document,
    response: Fetched,
    body_hash: [u8; 32],
}

impl Ingest {
    /// Polls due feeds until told to stop, then abandons what is in progress.
    /// Nothing is lost by that: a poll is saved entirely or not at all.
    pub async fn run_polls(self: Arc<Self>, mut stopping: watch::Receiver<bool>) {
        let mut polls = JoinSet::new();
        while !*stopping.borrow() {
            let pause = match self.claim(SLOTS - polls.len()).await {
                Ok(claims) => {
                    let idle = claims.is_empty();
                    for claim in claims {
                        let ingest = self.clone();
                        polls.spawn(async move { ingest.poll(claim).await });
                    }
                    if idle { IDLE } else { Duration::ZERO }
                }
                Err(error) => {
                    tracing::error!(%error, "cannot claim feeds");
                    DATABASE_DOWN
                }
            };
            if polls.len() == SLOTS {
                tokio::select! {
                    _ = polls.join_next() => {}
                    _ = stopping.changed() => {}
                }
            } else {
                tokio::select! {
                    () = sleep(pause) => {}
                    _ = stopping.changed() => {}
                }
            }
            while polls.try_join_next().is_some() {}
        }
        polls.shutdown().await;
        let released =
            sqlx::query("UPDATE app.feeds SET lease = NULL, leased_until = NULL WHERE lease = $1")
                .bind(self.lease)
                .execute(&self.pool);
        if let Err(error) = released.await {
            tracing::warn!(%error, "leases not released; they expire by themselves");
        }
    }

    /// Takes up to `most` feeds that are due.
    ///
    /// # Errors
    /// If the database is unavailable.
    pub async fn claim(&self, most: usize) -> Result<Vec<Claim>, IngestError> {
        let claims = sqlx::query_as(
            "SELECT id, url, adapter, etag, last_modified, body_hash, last_success_at, fail_count
             FROM app.claim_feeds($1, $2, make_interval(secs => $3))",
        )
        .bind(i32::try_from(most).unwrap_or(i32::MAX))
        .bind(self.lease)
        .bind(LEASE_SECONDS)
        .fetch_all(&self.pool)
        .await?;
        Ok(claims)
    }

    /// Polls one feed and records the outcome.
    pub async fn poll(&self, claim: Claim) {
        let (feed, failures) = (claim.id, claim.fail_count);
        let result = tokio::time::timeout(POLL_DEADLINE, self.try_poll(claim))
            .await
            .unwrap_or(Err(IngestError::Timeout));
        if let Err(error) = result {
            tracing::error!(%feed, %error, "poll abandoned");
            let fault = match error {
                IngestError::Budget => Some(PollError::Budget),
                error if error.is_permanent() => Some(PollError::Unusable),
                _ => None,
            };
            if let Some(error) = fault
                && self.record_failure(feed, failures, &error).await.is_ok()
            {
                return;
            }
            let released = sqlx::query(
                "UPDATE app.feeds SET lease = NULL, leased_until = NULL,
                     next_fetch_at = now() + make_interval(secs => $3)
                 WHERE id = $1 AND lease = $2",
            )
            .bind(feed)
            .bind(self.lease)
            .bind(RETRY_SECONDS)
            .execute(&self.pool);
            // If this fails too, the lease simply expires.
            let _ = released.await;
        }
    }

    async fn try_poll(&self, claim: Claim) -> Result<(), IngestError> {
        let feed = claim.id;
        match self.download(&claim).await? {
            Err(error) => {
                tracing::info!(%feed, %error, "feed failed");
                self.record_failure(feed, claim.fail_count, &error).await
            }
            Ok(None) => self.record_unchanged(feed).await,
            Ok(Some(changed)) => {
                let first = claim.last_success_at.is_none();
                let validators = changed.response.validators.clone();
                let batch = self
                    .prepare(feed, changed.document, Some(changed.response), first)
                    .await?;
                let title = changed.title.map(|title| title.to_title());

                let mut tx = self.pool.begin().await?;
                // While entries are left over, the document must not look
                // familiar next time.
                let done = !batch.more;
                let updated = sqlx::query(
                    "UPDATE app.feeds SET title = coalesce(nullif($3, ''), title),
                         etag = $4, last_modified = $5, body_hash = $6 WHERE id = $1 AND lease = $2",
                )
                .bind(feed)
                .bind(self.lease)
                .bind(title)
                .bind(validators.etag.filter(|_| done))
                .bind(validators.last_modified.filter(|_| done))
                .bind(done.then_some(changed.body_hash.as_slice()))
                .execute(&mut *tx)
                .await?;
                if updated.rows_affected() == 0 {
                    return Err(IngestError::LeaseLost);
                }
                let count = self.save(&mut tx, feed, &batch).await?;
                let wait = if done {
                    self.next_poll(&mut tx, feed).await?
                } else {
                    // Not at once: a feed can go on for ever.
                    LEFTOVER_SECONDS
                };
                self.finish(&mut tx, feed, wait).await?;
                tx.commit().await?;
                if count > 0 {
                    tracing::info!(%feed, count, "new items");
                }
                Ok(())
            }
        }
    }

    /// Fetches and parses. `None` means nothing changed.
    async fn download(
        &self,
        claim: &Claim,
    ) -> Result<Result<Option<Changed>, PollError>, IngestError> {
        let validators = Validators {
            etag: claim.etag.clone(),
            last_modified: claim.last_modified.clone(),
        };
        let fetched = match fetch_url(&claim.url, self.rsshub.as_ref()) {
            Ok(url) => self.fetcher.fetch(url, &validators).await,
            Err(error) => Err(error.into()),
        };
        let response = match fetched {
            Ok(Outcome::Fetched(response)) => *response,
            Ok(Outcome::NotModified) => return Ok(Ok(None)),
            Err(error) => return Ok(Err(error.into())),
        };
        let body_hash = *blake3::hash(&response.body).as_bytes();
        if claim.body_hash.as_deref() == Some(body_hash.as_slice()) {
            return Ok(Ok(None));
        }
        let Ok(kind) = claim.adapter.parse::<Kind>() else {
            return Ok(Err(FetchError::Url(UrlError::Scheme).into()));
        };
        let turn = self.parsing.clone().acquire_owned().await;
        let parsed = tokio::task::spawn_blocking(move || {
            let _turn = turn;
            let mut document = kind.parse(&response.body, Some(&response.url))?;
            Ok(Changed {
                title: document.title.take(),
                document,
                response,
                body_hash,
            })
        });
        Ok(crate::parsed(parsed.await)?
            .map(Some)
            .map_err(PollError::from))
    }

    async fn record_unchanged(&self, feed: Uuid) -> Result<(), IngestError> {
        let mut tx = self.pool.begin().await?;
        let wait = self.next_poll(&mut tx, feed).await?;
        self.finish(&mut tx, feed, wait).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn record_failure(
        &self,
        feed: Uuid,
        failures: i32,
        error: &PollError,
    ) -> Result<(), IngestError> {
        let mut tx = self.pool.begin().await?;
        let failures = failures.saturating_add(1);
        let wait = backoff(interval(&mut tx, feed).await?, failures);
        let wait = jittered(wait.max(error.retry_after()).min(DAY_SECONDS));
        let updated = sqlx::query(
            "UPDATE app.feeds SET lease = NULL, leased_until = NULL, fail_count = $3,
                 last_error = $4, next_fetch_at = now() + make_interval(secs => $5)
             WHERE id = $1 AND lease = $2",
        )
        .bind(feed)
        .bind(self.lease)
        .bind(failures)
        .bind(error.code())
        .bind(wait)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(IngestError::LeaseLost);
        }
        tx.commit().await?;
        Ok(())
    }

    async fn next_poll(&self, tx: &mut PgConnection, feed: Uuid) -> Result<f64, sqlx::Error> {
        Ok(jittered(interval(tx, feed).await?))
    }

    /// Records a success and gives the feed back.
    async fn finish(
        &self,
        tx: &mut PgConnection,
        feed: Uuid,
        wait: f64,
    ) -> Result<(), IngestError> {
        let updated = sqlx::query(
            "UPDATE app.feeds SET lease = NULL, leased_until = NULL, fail_count = 0,
                 last_error = NULL, last_success_at = now(),
                 next_fetch_at = now() + make_interval(secs => $3)
             WHERE id = $1 AND lease = $2",
        )
        .bind(feed)
        .bind(self.lease)
        .bind(wait)
        .execute(tx)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(IngestError::LeaseLost);
        }
        Ok(())
    }
}

/// Seconds between polls of a feed.
async fn interval(tx: &mut PgConnection, feed: Uuid) -> Result<f64, sqlx::Error> {
    sqlx::query_scalar("SELECT extract(epoch FROM app.poll_interval($1))::float8")
        .bind(feed)
        .fetch_one(tx)
        .await
}

/// Doubles with every failure in a row after the first, up to a day.
fn backoff(interval: f64, failures: i32) -> f64 {
    let doublings = (failures - 1).clamp(0, 10);
    (interval * f64::from(1 << doublings)).min(DAY_SECONDS)
}

/// Spreads polls out, by up to a tenth in either direction.
fn jittered(seconds: f64) -> f64 {
    let random = getrandom::u32().unwrap_or(u32::MAX / 2);
    seconds * (0.9 + 0.2 * f64::from(random) / f64::from(u32::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failures_back_off_up_to_a_day() {
        let hours = |failures| backoff(1800.0, failures) / 3600.0;
        let waits: Vec<f64> = (1..=8).map(hours).collect();
        assert_eq!(waits, [0.5, 1.0, 2.0, 4.0, 8.0, 16.0, 24.0, 24.0]);
        assert_eq!(hours(i32::MAX), 24.0);
    }

    #[test]
    fn jitter_stays_within_a_tenth() {
        for _ in 0..1000 {
            let wait = jittered(1000.0);
            assert!((900.0..=1100.0).contains(&wait), "{wait}");
        }
        assert_ne!(jittered(1000.0), jittered(1000.0));
    }

    #[test]
    fn a_blocked_address_is_not_told_apart_from_an_unknown_name() {
        let code = |error: FetchError| PollError::from(error).code();
        assert_eq!(code(FetchError::Blocked), code(FetchError::Dns));
    }
}
