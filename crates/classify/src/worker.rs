//! Works through `app.classification_jobs`.

use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use feed_crypto::{KeyRing, Purpose};
use feed_db::{
    TenantTx,
    keystore::{self, KeyError},
};
use feed_fetch::Reach;
use reqwest::Client;
use secrecy::SecretString;
use sqlx::{FromRow, PgConnection, PgPool, types::Json};
use time::OffsetDateTime;
use tokio::{
    sync::watch,
    task::JoinSet,
    time::{Instant, sleep},
};
use uuid::Uuid;

use crate::{
    model::{self, AskError, Model},
    prompt::{Article, PROMPT_VERSION},
    score::{Words, score},
    verdict::{Tier, Verdict},
};

/// Calls that may give an unusable answer before the item is parked.
const MAX_ATTEMPTS: i32 = 3;
/// Longer than a call can take, plus the scoring after it.
const LEASE: Duration = Duration::from_mins(5);
/// How long a model that could not be reached is left alone.
const PAUSE: Duration = Duration::from_secs(30);
const IDLE: Duration = Duration::from_secs(1);
const AFTER_ERROR: Duration = Duration::from_secs(10);
/// Tenants scored in one transaction.
const PAGE: i32 = 5000;

#[derive(Debug, thiserror::Error)]
pub enum ClassifyError {
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    Key(#[from] KeyError),
}

/// The kinds of work, each with a loop of its own, so that none waits for a
/// slower one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Work {
    /// Everything that needs no call.
    Scoring,
    /// Calls to the operator's model. Its results are for everyone.
    Shared,
    /// Calls to tenants' own models. Each result is for that tenant only.
    Own,
}

#[derive(FromRow)]
struct Job {
    item: Uuid,
    /// Nil for the shared model.
    owner: Uuid,
    /// `call`, `finish` or `postpone`.
    action: String,
    attempt: i32,
    /// It has been without an answer for a day.
    given_up: bool,
}

#[derive(FromRow)]
struct Row {
    title: String,
    url: Option<String>,
    body_clean: String,
    published_at: Option<OffsetDateTime>,
    fetched_at: OffsetDateTime,
}

/// What became of a call.
enum Outcome {
    Verdict(Verdict, String),
    Unusable(String),
    /// The server refused the question, however short.
    Refused,
    Unreachable,
}

pub struct Classifier {
    pool: PgPool,
    ring: Arc<KeyRing>,
    shared: Option<Model>,
    /// For tenants' own models: public addresses only, TLS only.
    client: Client,
    lease: Uuid,
    page: i32,
    /// The shared model could not be reached. No calls until then, or every
    /// item would have to find that out for itself.
    down_until: Mutex<Option<Instant>>,
}

impl Classifier {
    /// Without a shared model, items are scored without a classification.
    ///
    /// # Errors
    /// If TLS cannot be set up.
    pub fn new(
        pool: PgPool,
        ring: Arc<KeyRing>,
        shared: Option<Model>,
    ) -> Result<Self, reqwest::Error> {
        let client = model::client(feed_fetch::guarded(Reach::Public).https_only(true))?;
        Ok(Self {
            pool,
            ring,
            shared,
            client,
            lease: Uuid::new_v4(),
            page: PAGE,
            down_until: Mutex::new(None),
        })
    }

    /// As if the pause after an outage were over.
    #[cfg(feature = "testing")]
    pub fn resume(&self) {
        *self.down_until() = None;
    }

    /// Reaches tenants' models through `client`, whatever it allows.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn for_tests(self, client: Client, page: i32) -> Self {
        Self {
            client,
            page,
            ..self
        }
    }

    /// Works until told to stop, on up to `slots` jobs at once. Then it gives
    /// back what is in progress.
    pub async fn run(
        self: Arc<Self>,
        work: Work,
        slots: usize,
        mut stopping: watch::Receiver<bool>,
    ) {
        let mut jobs = JoinSet::new();
        while !*stopping.borrow() {
            let pause = match self.claim(work, slots - jobs.len()).await {
                Ok(claimed) => {
                    let idle = claimed.is_empty();
                    for job in claimed {
                        let this = self.clone();
                        jobs.spawn(async move { this.work(job).await });
                    }
                    if idle { IDLE } else { Duration::ZERO }
                }
                Err(error) => {
                    tracing::error!(%error, "cannot claim classifications");
                    AFTER_ERROR
                }
            };
            if jobs.len() == slots {
                tokio::select! {
                    _ = jobs.join_next() => {}
                    _ = stopping.changed() => {}
                }
            } else {
                tokio::select! {
                    () = sleep(pause) => {}
                    Some(_) = jobs.join_next() => {}
                    _ = stopping.changed() => {}
                }
            }
            while jobs.try_join_next().is_some() {}
        }
        jobs.shutdown().await;
    }

    /// Gives back whatever [`run`](Self::run) left unfinished.
    ///
    /// # Errors
    /// If the database is unavailable. The jobs then return by themselves.
    pub async fn release(&self) -> Result<(), sqlx::Error> {
        sqlx::query("SELECT app.release_classifications($1)")
            .bind(self.lease)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Does what is due now, one job after the other. Returns how many.
    ///
    /// # Errors
    /// If the database is unavailable.
    #[cfg(feature = "testing")]
    pub async fn run_due(&self, work: Work) -> Result<usize, ClassifyError> {
        let mut count = 0;
        loop {
            let jobs = self.claim(work, 1).await?;
            if jobs.is_empty() {
                return Ok(count);
            }
            count += jobs.len();
            for job in jobs {
                self.try_work(&job).await?;
            }
        }
    }

    async fn claim(&self, work: Work, most: usize) -> Result<Vec<Job>, sqlx::Error> {
        let down = self
            .down_until()
            .is_some_and(|until| until > Instant::now());
        if most == 0 || (work == Work::Shared && (down || self.shared.is_none())) {
            return Ok(Vec::new());
        }
        let query = if work == Work::Scoring {
            sqlx::query_as(
                "SELECT * FROM app.claim_scorings($1, $2, $3, $4, make_interval(secs => $5))",
            )
            .bind(self.shared.is_some())
            .bind(down)
        } else {
            sqlx::query_as("SELECT * FROM app.claim_calls($1, $2, $3, make_interval(secs => $4))")
                .bind(work == Work::Own)
        };
        query
            .bind(i32::try_from(most).unwrap_or(i32::MAX))
            .bind(self.lease)
            .bind(LEASE.as_secs_f64())
            .fetch_all(&self.pool)
            .await
    }

    fn down_until(&self) -> MutexGuard<'_, Option<Instant>> {
        self.down_until
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    async fn work(&self, job: Job) {
        // Whatever failed was ours. The job returns when its lease expires.
        if let Err(error) = self.try_work(&job).await {
            tracing::error!(item = %job.item, %error, "classification abandoned");
        }
    }

    async fn try_work(&self, job: &Job) -> Result<(), ClassifyError> {
        let row: Row = sqlx::query_as(
            "SELECT title, url, body_clean, published_at, fetched_at FROM app.items WHERE id = $1",
        )
        .bind(job.item)
        .fetch_one(&self.pool)
        .await?;
        // Also known if a worker was stopped between storing and scoring.
        if let Some(tier) = self.stored_tier(job).await? {
            return self.settle(job, &row, Some(tier), "classified", None).await;
        }
        if job.action == "finish" {
            return self.settle(job, &row, None, "unclassified", None).await;
        }
        if job.action == "postpone" {
            return self.unreachable(job, &row).await;
        }
        if job.attempt > MAX_ATTEMPTS {
            // Only if workers failed or crashed over it.
            return self
                .settle(job, &row, None, "failed", Some("abandoned"))
                .await;
        }
        let outcome = if job.owner.is_nil() {
            self.ask_shared(job, &row).await
        } else {
            self.ask_own(job, &row).await?
        };
        match outcome {
            Outcome::Verdict(verdict, model) => {
                self.store(job, &verdict, &model).await?;
                self.settle(job, &row, Some(verdict.tier), "classified", None)
                    .await
            }
            Outcome::Unusable(error) if job.attempt >= MAX_ATTEMPTS => {
                tracing::warn!(item = %job.item, error, "item could not be classified");
                self.settle(job, &row, None, "failed", Some(&error)).await
            }
            Outcome::Unusable(_) => self.retry(job, true).await,
            Outcome::Refused | Outcome::Unreachable => self.unreachable(job, &row).await,
        }
    }

    /// Nobody has to wait for the model to come back: the item gets a
    /// provisional score. After a day without a model, that becomes final.
    async fn unreachable(&self, job: &Job, row: &Row) -> Result<(), ClassifyError> {
        if job.given_up {
            let reason = Some("unreachable for a day");
            return self.settle(job, row, None, "failed", reason).await;
        }
        self.score_all(job, row, None, "waiting").await?;
        self.retry(job, false).await
    }

    async fn ask_shared(&self, job: &Job, row: &Row) -> Outcome {
        let Some(model) = &self.shared else {
            return Outcome::Unreachable;
        };
        let (outcome, problem) = outcome(model, job, row).await;
        if matches!(outcome, Outcome::Unreachable) {
            *self.down_until() = Some(Instant::now() + PAUSE);
        }
        if let Some(code) = problem {
            tracing::warn!(item = %job.item, code, "the shared model gave no usable answer");
        }
        outcome
    }

    async fn ask_own(&self, job: &Job, row: &Row) -> Result<Outcome, ClassifyError> {
        let mut tx = TenantTx::begin(&self.pool, job.owner).await?;
        let settings: Option<(String, String, Vec<u8>)> =
            sqlx::query_as("SELECT endpoint, model, api_key FROM app.model_settings")
                .fetch_optional(&mut *tx)
                .await?;
        let Some((endpoint, name, sealed)) = settings else {
            // Removed just now. The next claim will not ask for a call.
            return Ok(Outcome::Unreachable);
        };
        let key = keystore::open(&mut tx, &self.ring, Purpose::ModelKey, &sealed).await?;
        let key = SecretString::from(String::from_utf8_lossy(&key).into_owned());
        // Not across the call: that may take minutes.
        tx.commit().await?;
        let (outcome, problem) = match Model::own(self.client.clone(), &endpoint, name, key) {
            Ok(model) => outcome(&model, job, row).await,
            Err(_) => (Outcome::Unreachable, Some("not_allowed".to_owned())),
        };
        let mut tx = TenantTx::begin(&self.pool, job.owner).await?;
        let down = matches!(outcome, Outcome::Unreachable).then_some(PAUSE.as_secs_f64());
        sqlx::query(
            "UPDATE app.model_settings
             SET last_error = $1, down_until = now() + make_interval(secs => $2)
             WHERE last_error IS DISTINCT FROM $1 OR $2 IS NOT NULL",
        )
        .bind(problem)
        .bind(down)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(outcome)
    }

    async fn stored_tier(&self, job: &Job) -> Result<Option<Tier>, sqlx::Error> {
        let tier: Option<String> = if job.owner.is_nil() {
            sqlx::query_scalar("SELECT tier FROM app.classifications WHERE item_id = $1")
                .bind(job.item)
                .fetch_optional(&self.pool)
                .await?
        } else {
            let mut tx = TenantTx::begin(&self.pool, job.owner).await?;
            sqlx::query_scalar("SELECT tier FROM app.tenant_classifications WHERE item_id = $1")
                .bind(job.item)
                .fetch_optional(&mut *tx)
                .await?
        };
        Ok(tier.and_then(|tier| serde_json::from_value(tier.into()).ok()))
    }

    async fn store(&self, job: &Job, verdict: &Verdict, model: &str) -> Result<(), sqlx::Error> {
        if job.owner.is_nil() {
            let mut connection = self.pool.acquire().await?;
            let sql = "INSERT INTO app.classifications
                           (item_id, tier, priority_hint, model_score, entities, summary,
                            model_version, prompt_version)
                       VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING";
            insert(&mut connection, sql, job, verdict, model).await
        } else {
            let mut tx = TenantTx::begin(&self.pool, job.owner).await?;
            let sql = "INSERT INTO app.tenant_classifications
                           (item_id, tier, priority_hint, model_score, entities, summary,
                            model_version, prompt_version, tenant_id)
                       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, app.current_tenant())
                       ON CONFLICT DO NOTHING";
            insert(&mut tx, sql, job, verdict, model).await?;
            tx.commit().await
        }
    }

    /// Scores the item for everyone who waits, then removes the job.
    async fn settle(
        &self,
        job: &Job,
        row: &Row,
        tier: Option<Tier>,
        state: &str,
        failure: Option<&str>,
    ) -> Result<(), ClassifyError> {
        loop {
            self.score_all(job, row, tier, state).await?;
            // Not done if the item was delivered to somebody else meanwhile.
            let done: bool = sqlx::query_scalar("SELECT app.finish_classification($1, $2, $3, $4)")
                .bind(job.item)
                .bind(job.owner)
                .bind(self.lease)
                .bind(failure)
                .fetch_one(&self.pool)
                .await?;
            if done {
                return Ok(());
            }
        }
    }

    async fn score_all(
        &self,
        job: &Job,
        row: &Row,
        tier: Option<Tier>,
        state: &str,
    ) -> Result<(), ClassifyError> {
        let text = format!("{}\n{}", row.title, row.body_clean).to_lowercase();
        let words = Words::of(&text);
        let age = OffsetDateTime::now_utc() - row.published_at.unwrap_or(row.fetched_at);
        let mut after = Uuid::nil();
        loop {
            let targets: Vec<(Uuid, Vec<String>)> =
                sqlx::query_as("SELECT * FROM app.scoring_targets($1, $2, $3, $4)")
                    .bind(job.item)
                    .bind(job.owner)
                    .bind(after)
                    .bind(self.page)
                    .fetch_all(&self.pool)
                    .await?;
            let Some((last, _)) = targets.last() else {
                return Ok(());
            };
            after = *last;
            let (mut tenants, mut priorities, mut scores) = (Vec::new(), Vec::new(), Vec::new());
            for (tenant, keywords) in &targets {
                let hits = keywords
                    .iter()
                    .filter(|keyword| words.contain(keyword))
                    .count();
                let result = score(tier, hits, age);
                tenants.push(*tenant);
                priorities.push(result.priority);
                scores.push(result.score);
            }
            sqlx::query("SELECT app.apply_scores($1, $2, $3, $4, $5)")
                .bind(job.item)
                .bind(state)
                .bind(tenants)
                .bind(priorities)
                .bind(scores)
                .execute(&self.pool)
                .await?;
        }
    }

    async fn retry(&self, job: &Job, answered: bool) -> Result<(), ClassifyError> {
        sqlx::query("SELECT app.retry_classification($1, $2, $3, $4)")
            .bind(job.item)
            .bind(job.owner)
            .bind(self.lease)
            .bind(answered)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

/// Makes the call. Also returns a code for whatever went wrong.
async fn outcome(model: &Model, job: &Job, row: &Row) -> (Outcome, Option<String>) {
    let article = Article {
        title: row.title.clone(),
        url: row.url.clone(),
        published_at: row.published_at,
        body: row.body_clean.clone(),
    };
    match model.classify(&article, job.attempt.unsigned_abs()).await {
        Ok(verdict) => (Outcome::Verdict(verdict, model.name().to_owned()), None),
        Err(AskError::Answer(reason)) => (
            Outcome::Unusable(reason.to_string()),
            Some("invalid_answer".to_owned()),
        ),
        Err(AskError::Question(status)) => {
            let code = format!("http_{}", status.as_u16());
            // It may have been too long, so the next attempts send less. If that
            // does not help, the settings are wrong, which is not the item's fault.
            let outcome = if job.attempt < MAX_ATTEMPTS {
                Outcome::Unusable(code.clone())
            } else {
                Outcome::Refused
            };
            (outcome, Some(code))
        }
        Err(AskError::Unreachable(code)) => (Outcome::Unreachable, Some(code)),
    }
}

async fn insert(
    db: &mut PgConnection,
    sql: &'static str,
    job: &Job,
    verdict: &Verdict,
    model: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(sql)
        .bind(job.item)
        .bind(verdict.tier.as_str())
        .bind(verdict.priority_hint as i16)
        .bind(i16::from(verdict.score))
        .bind(Json(&verdict.entities))
        .bind(&verdict.summary)
        .bind(model)
        .bind(PROMPT_VERSION)
        .execute(db)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn own_models_are_reached_in_public_and_over_tls_only() {
        let pool = PgPool::connect_lazy("postgres://nobody@127.0.0.1/none").unwrap();
        let classifier = Classifier::new(pool, feed_testing::key_ring(), None).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        for scheme in ["https", "http"] {
            let url = format!("{scheme}://localhost:{port}/");
            assert!(classifier.client.get(url).send().await.is_err());
        }
        let plain = classifier.client.get("http://192.0.2.1/").send().await;
        assert!(plain.unwrap_err().is_builder(), "plain HTTP was tried");
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err(), "it was contacted");
    }
}
