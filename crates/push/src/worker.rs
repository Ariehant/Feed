//! Sends what is due. Runs in the worker.

use std::{
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use data_encoding::HEXLOWER;
use feed_common::config::{ConfigError, Env};
use feed_crypto::KeyRing;
use feed_db::{
    TenantTx,
    keystore::{self, KeyError},
};
use feed_fetch::Reach;
use feed_ingest::inbox::{self, InboxError, Item, Status};
use feed_mail::MailError;
use hmac::{Hmac, KeyInit, Mac};
use reqwest::{Client, ClientBuilder, StatusCode, header};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sha2::Sha256;
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::{sync::watch, task::JoinSet, time::sleep};
use url::Url;
use uuid::Uuid;

use crate::{
    Channel, NtfyServer, Webhook, invalid,
    notice::{Kind, Notice},
};

const IDLE: Duration = Duration::from_secs(1);
const AFTER_ERROR: Duration = Duration::from_secs(10);
/// Notifications on their way at the same time.
const SLOTS: usize = 16;
/// Tenants whose notifications are queued at once.
const TENANTS: i32 = 100;
/// If the worker dies while sending, a message comes back after this long.
const HIDDEN_SECONDS: i32 = 120;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TIMEOUT: Duration = Duration::from_secs(15);
const FIRST_RETRY: Duration = Duration::from_mins(1);
const LAST_RETRY: Duration = Duration::from_hours(1);
/// Nobody wants to hear of something urgent a day later.
const GIVE_UP: Duration = Duration::from_hours(24);
/// A test is only of interest while somebody waits for it.
const GIVE_UP_TEST: Duration = Duration::from_mins(5);

#[derive(Debug, thiserror::Error)]
pub enum Failure {
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Inbox(#[from] InboxError),
    #[error(transparent)]
    Mail(#[from] MailError),
    #[error("does not decode: {0}")]
    Decoding(#[from] serde_json::Error),
    #[error("a stored address is not a URL")]
    Address,
}

impl Failure {
    /// Whether it can work next time.
    fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::Database(_)
                | Self::Key(KeyError::Database(_))
                | Self::Inbox(_)
                | Self::Mail(MailError::Database(_) | MailError::Key(KeyError::Database(_)))
        )
    }
}

/// As `app.queue_push` and `app.test_push` write it.
#[derive(Debug, Deserialize)]
struct Job {
    tenant: Uuid,
    channel: Channel,
    #[serde(rename = "type")]
    kind: Kind,
    /// Of an alert.
    #[serde(default)]
    items: Vec<Uuid>,
    #[serde(default)]
    total: i64,
    /// Of a digest.
    #[serde(default, with = "time::serde::rfc3339::option")]
    from: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    until: Option<OffsetDateTime>,
}

#[derive(sqlx::FromRow)]
struct Queued {
    msg_id: i64,
    read_ct: i32,
    enqueued_at: OffsetDateTime,
    message: serde_json::Value,
}

/// Why something did not arrive.
#[derive(Debug, PartialEq, Eq)]
struct Undelivered {
    /// Shown to the tenant, so it says nothing about our network.
    code: String,
    retry_after: Option<Duration>,
}

pub struct Pusher {
    pool: PgPool,
    ring: Arc<KeyRing>,
    app: Url,
    server: NtfyServer,
    token: Option<SecretString>,
    /// For the ntfy server, which the operator chose.
    ntfy: Client,
    /// For addresses that tenants chose.
    public: Client,
    /// The ntfy server limits all tenants together, so they wait together.
    ntfy_pause: Mutex<Option<Instant>>,
}

fn client(builder: ClientBuilder) -> Result<Client, reqwest::Error> {
    builder
        .user_agent("feed")
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(TIMEOUT)
        .pool_max_idle_per_host(1)
        .build()
}

impl Pusher {
    /// # Errors
    /// If a setting is missing or wrong.
    pub fn from_env(env: &Env, pool: PgPool, ring: Arc<KeyRing>) -> Result<Self, ConfigError> {
        let server = NtfyServer::from_env(env)?;
        let unusable = |error: reqwest::Error| invalid("FEED_NTFY_URL", error.to_string());
        Ok(Self {
            pool,
            ring,
            app: env.required("FEED_PUBLIC_URL")?,
            token: env.optional_secret("FEED_NTFY_TOKEN")?,
            ntfy: client(feed_fetch::guarded(server.reach())).map_err(unusable)?,
            public: client(feed_fetch::guarded(Reach::Public).https_only(true))
                .map_err(unusable)?,
            server,
            ntfy_pause: Mutex::new(None),
        })
    }

    /// Uses `client` for everything, **unchecked**.
    #[must_use]
    pub fn for_tests(mut self, client: Client) -> Self {
        self.ntfy = client.clone();
        self.public = client;
        self
    }

    /// Sends notifications until told to stop, then finishes those on their way.
    pub async fn run(self: Arc<Self>, mut stopping: watch::Receiver<bool>) {
        let mut sending = JoinSet::new();
        while !*stopping.borrow() {
            let pause = match self.take(SLOTS - sending.len()).await {
                Ok((due, queued)) => {
                    let idle = due == 0 && queued.is_empty();
                    for one in queued {
                        let pusher = self.clone();
                        sending.spawn(async move { pusher.handle(one).await });
                    }
                    if idle { IDLE } else { Duration::ZERO }
                }
                Err(error) => {
                    tracing::error!(%error, "cannot tell which notifications are due");
                    AFTER_ERROR
                }
            };
            if sending.len() == SLOTS {
                tokio::select! {
                    _ = sending.join_next() => {}
                    _ = stopping.changed() => {}
                }
            } else {
                tokio::select! {
                    () = sleep(pause) => {}
                    _ = stopping.changed() => {}
                }
            }
            while sending.try_join_next().is_some() {}
        }
        while sending.join_next().await.is_some() {}
    }

    /// Handles everything that is due now, one after the other.
    ///
    /// # Errors
    /// If the database is unavailable.
    pub async fn run_once(&self) -> Result<usize, sqlx::Error> {
        let mut handled = 0;
        loop {
            let (due, queued) = self.take(SLOTS).await?;
            if due == 0 && queued.is_empty() {
                return Ok(handled);
            }
            for one in queued {
                self.handle(one).await;
                handled += 1;
            }
        }
    }

    async fn take(&self, most: usize) -> Result<(i32, Vec<Queued>), sqlx::Error> {
        let due = sqlx::query_scalar("SELECT app.queue_pushes($1)")
            .bind(TENANTS)
            .fetch_one(&self.pool)
            .await?;
        let queued = sqlx::query_as(
            "SELECT msg_id, read_ct, enqueued_at, message FROM pgmq.read('push', $1, $2)",
        )
        .bind(HIDDEN_SECONDS)
        .bind(i32::try_from(most).unwrap_or(i32::MAX))
        .fetch_all(&self.pool)
        .await?;
        Ok((due, queued))
    }

    async fn handle(&self, queued: Queued) {
        let Queued {
            msg_id: id,
            read_ct,
            enqueued_at,
            message,
        } = queued;
        let tenant = message["tenant"].as_str().map(ToOwned::to_owned);
        let result = match serde_json::from_value::<Job>(message) {
            Ok(job) => {
                let age = OffsetDateTime::now_utc() - enqueued_at;
                self.process(id, read_ct, age, &job).await
            }
            Err(error) => Err(error.into()),
        };
        if let Err(error) = result {
            if error.is_transient() {
                // It comes back by itself.
                tracing::warn!(id, tenant, %error, "notification postponed");
                return;
            }
            tracing::error!(id, tenant, %error, "notification dropped");
            if let Err(error) = delete(&self.pool, id).await {
                tracing::warn!(id, %error, "it will be dropped again");
            }
        }
    }

    async fn process(
        &self,
        id: i64,
        attempt: i32,
        age: time::Duration,
        job: &Job,
    ) -> Result<(), Failure> {
        let mut tx = TenantTx::begin(&self.pool, job.tenant).await?;
        // It may have been removed since, or the plan may have changed.
        let wanted: bool = sqlx::query_scalar("SELECT $1 = ANY (app.own_push_kinds())")
            .bind(job.channel)
            .fetch_one(&mut *tx)
            .await?;
        let found = if wanted {
            self.look_up(&mut tx, job).await?
        } else {
            None
        };
        let Some((items, total)) = found else {
            delete(&mut *tx, id).await?;
            tx.commit().await?;
            return Ok(());
        };
        let notice = Notice {
            kind: job.kind,
            items: &items,
            total,
            app: &self.app,
        };
        if job.channel == Channel::Email {
            self.enqueue_email(&mut tx, &notice).await?;
            delete(&mut *tx, id).await?;
            tx.commit().await?;
            return Ok(());
        }

        let address: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT address FROM app.push_channels WHERE kind = $1")
                .bind(job.channel)
                .fetch_optional(&mut *tx)
                .await?;
        // `wanted` was true, but that is another statement.
        let Some(address) = address else {
            return Ok(());
        };
        let address = keystore::open(&mut tx, &self.ring, job.channel.purpose(), &address).await?;
        // Not held while somebody else's server takes its time.
        tx.commit().await?;

        let result = if job.channel == Channel::Ntfy {
            self.send_ntfy(&notice, &String::from_utf8_lossy(&address))
                .await
        } else {
            self.send_webhook(&notice, id, serde_json::from_slice(&address)?)
                .await?
        };

        let mut tx = TenantTx::begin(&self.pool, job.tenant).await?;
        sqlx::query(
            "UPDATE app.push_channels SET last_error = $2,
                 last_success_at = CASE WHEN $2 IS NULL THEN now() ELSE last_success_at END
             WHERE kind = $1",
        )
        .bind(job.channel)
        .bind(result.as_ref().err().map(|error| &error.code))
        .execute(&mut *tx)
        .await?;
        let give_up = if job.kind == Kind::Test {
            GIVE_UP_TEST
        } else {
            GIVE_UP
        };
        match result {
            Ok(()) => {
                tracing::info!(id, channel = %job.channel, kind = ?job.kind, "notification sent");
                delete(&mut *tx, id).await?;
            }
            Err(error) if age >= give_up => {
                tracing::warn!(id, channel = %job.channel, error.code, "notification given up");
                delete(&mut *tx, id).await?;
            }
            Err(error) => {
                let wait = backoff(attempt).max(error.retry_after.unwrap_or_default());
                tracing::info!(id, channel = %job.channel, error.code, "notification not sent");
                sqlx::query("SELECT pgmq.set_vt('push', $1, $2)")
                    .bind(id)
                    .bind(i32::try_from(wait.as_secs()).unwrap_or(i32::MAX))
                    .execute(&mut *tx)
                    .await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    /// The items to tell of, and how many there are. `None` if there is nothing
    /// to tell any more.
    async fn look_up(
        &self,
        tx: &mut TenantTx,
        job: &Job,
    ) -> Result<Option<(Vec<Item>, i64)>, Failure> {
        let digest = |priority| (priority, job.from, job.until);
        let (priority, from, until) = match job.kind {
            Kind::Test => return Ok(Some((Vec::new(), 0))),
            Kind::Alert => {
                let mut items = inbox::select(tx, &job.items).await?;
                let known = items.len();
                items.retain(|item| item.status == Status::Unread && item.priority == Some(1));
                let gone = i64::try_from(known - items.len()).unwrap_or_default();
                let total = (job.total - gone).max(i64::try_from(items.len()).unwrap_or_default());
                items.truncate(50);
                return Ok((!items.is_empty()).then_some((items, total)));
            }
            Kind::Daily => digest(2),
            Kind::Weekly => digest(3),
        };
        let (Some(from), Some(until)) = (from, until) else {
            return Ok(None);
        };
        let section = inbox::unread_between(tx, priority, from, until).await?;
        Ok((section.total > 0).then_some((section.items, section.total)))
    }

    async fn enqueue_email(&self, tx: &mut TenantTx, notice: &Notice<'_>) -> Result<(), Failure> {
        let members: Vec<String> = sqlx::query_scalar(
            "SELECT email FROM app.users WHERE push_email AND verified_at IS NOT NULL ORDER BY email",
        )
        .fetch_all(&mut **tx)
        .await?;
        for member in members {
            feed_mail::enqueue(tx, &self.ring, &notice.email(member)).await?;
        }
        Ok(())
    }

    async fn send_ntfy(&self, notice: &Notice<'_>, topic: &str) -> Result<(), Undelivered> {
        let paused = *self
            .ntfy_pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(left) = paused.and_then(|until| until.checked_duration_since(Instant::now())) {
            return Err(Undelivered {
                code: "http_429".to_owned(),
                retry_after: Some(left),
            });
        }
        let mut request = self
            .ntfy
            .post(self.server.0.clone())
            .json(&notice.ntfy(topic));
        if let Some(token) = &self.token {
            request = request.bearer_auth(token.expose_secret());
        }
        let result = deliver(request).await;
        if let Err(Undelivered { code, retry_after }) = &result
            && code == "http_429"
        {
            let pause = retry_after.unwrap_or(FIRST_RETRY);
            tracing::warn!(
                seconds = pause.as_secs(),
                "the ntfy server's limit is reached"
            );
            *self
                .ntfy_pause
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(Instant::now() + pause);
        }
        result
    }

    async fn send_webhook(
        &self,
        notice: &Notice<'_>,
        id: i64,
        webhook: Webhook,
    ) -> Result<Result<(), Undelivered>, Failure> {
        // The rules may have become stricter since it was stored.
        let Ok(url) = feed_fetch::parse_url(&webhook.url) else {
            return Ok(Err(Undelivered {
                code: "not_allowed".to_owned(),
                retry_after: None,
            }));
        };
        let body = serde_json::to_vec(&notice.webhook(id))?;
        let request = self
            .public
            .post(url)
            .header(header::CONTENT_TYPE, "application/json")
            .header(
                "x-hub-signature-256",
                sign(webhook.secret.as_bytes(), &body)?,
            )
            .body(body);
        Ok(deliver(request).await)
    }
}

/// In the same format that we expect of those who send to us.
fn sign(secret: &[u8], body: &[u8]) -> Result<String, Failure> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).map_err(|_| Failure::Address)?;
    mac.update(body);
    Ok(format!(
        "sha256={}",
        HEXLOWER.encode(&mac.finalize().into_bytes())
    ))
}

/// The answer's body is not read, let alone shown to anybody.
async fn deliver(request: reqwest::RequestBuilder) -> Result<(), Undelivered> {
    let failed = |code: String, retry_after| Undelivered { code, retry_after };
    let response = request.send().await.map_err(|error| {
        let code = if error.is_timeout() {
            "timeout"
        } else {
            "unreachable"
        };
        failed(code.to_owned(), None)
    })?;
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    let seconds = response
        .headers()
        .get(header::RETRY_AFTER)
        .filter(|_| {
            matches!(
                status,
                StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
            )
        })
        .and_then(|value| value.to_str().ok()?.parse().ok());
    let wait = seconds.map(|seconds| Duration::from_secs(seconds).min(LAST_RETRY));
    Err(failed(format!("http_{}", status.as_u16()), wait))
}

fn backoff(attempt: i32) -> Duration {
    let doublings = u32::try_from(attempt - 1).unwrap_or_default().min(10);
    (FIRST_RETRY * 2u32.pow(doublings)).min(LAST_RETRY)
}

async fn delete(executor: impl sqlx::PgExecutor<'_>, id: i64) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pgmq.delete('push', $1)")
        .bind(id)
        .execute(executor)
        .await?;
    Ok(())
}
