//! Classification and scoring against real Postgres and pgBouncer, with a
//! stand-in for the model. Run with `scripts/test-db.sh`.
#![allow(clippy::unwrap_used, reason = "integration test")]

mod fake;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use fake::{Authority, FakeModel, verdict};
use feed_classify::{Classifier, Model, Work, settings};
use feed_common::config::Env;
use feed_db::{TenantTx, keystore};
use feed_ingest::{
    inbox::{self, Filter, Item},
    subscriptions,
};
use feed_testing::{connect, key_ring, pool};
use reqwest::Certificate;
use serde_json::json;
use sqlx::{AssertSqlSafe, Connection, PgPool};
use tokio::{
    sync::{Mutex, MutexGuard, watch},
    time::Instant,
};
use uuid::Uuid;

/// Workers take whatever is due, so these tests take turns.
static TURN: Mutex<()> = Mutex::const_new(());

struct World {
    web: PgPool,
    worker: PgPool,
    model: FakeModel,
    _turn: MutexGuard<'static, ()>,
}

struct Tenant {
    id: Uuid,
    web: PgPool,
}

fn shared_model(address: SocketAddr) -> Option<Model> {
    Model::from_env(&Env::from_fn(move |key| match key {
        "FEED_MODEL_ENDPOINT" => Some(format!("http://{address}/v1")),
        "FEED_MODEL_NAME" => Some("shared-model".to_owned()),
        "FEED_MODEL_CONTEXT_TOKENS" => Some("8192".to_owned()),
        _ => None,
    }))
    .unwrap()
}

impl World {
    async fn new() -> Self {
        let turn = TURN.lock().await;
        for rows in [
            "feeds WHERE url <> 'sample:'",
            "items WHERE title NOT LIKE 'Sample:%'",
            "classification_jobs",
            "model_usage",
        ] {
            execute(&format!("DELETE FROM app.{rows}")).await;
        }
        Self {
            web: pool("feed_web").await,
            worker: pool("feed_worker").await,
            model: FakeModel::start().await,
            _turn: turn,
        }
    }

    fn classifier(&self) -> Classifier {
        let model = shared_model(self.model.address);
        Classifier::new(self.worker.clone(), key_ring(), model).unwrap()
    }

    async fn tenant(&self) -> Tenant {
        self.tenant_on("free").await
    }

    async fn tenant_on(&self, plan: &str) -> Tenant {
        let id = Uuid::new_v4();
        let mut tx = TenantTx::begin(&self.web, id).await.unwrap();
        sqlx::query("INSERT INTO app.tenants (id, slug, name) VALUES ($1, 't-' || $1::uuid, 'x')")
            .bind(id)
            .execute(&mut *tx)
            .await
            .unwrap();
        keystore::create(&mut tx, &key_ring()).await.unwrap();
        tx.commit().await.unwrap();
        execute(&format!(
            "UPDATE app.tenants SET plan = '{plan}' WHERE id = '{id}'"
        ))
        .await;
        Tenant {
            id,
            web: self.web.clone(),
        }
    }

    /// Adds items to a feed and delivers them to its subscribers.
    async fn publish(&self, feed: Uuid, titles: &[&str]) -> Vec<Uuid> {
        let ids: Vec<Uuid> = titles.iter().map(|_| Uuid::new_v4()).collect();
        let titles: Vec<String> = titles.iter().map(|title| (*title).to_owned()).collect();
        self.store(&ids, &titles).await;
        self.deliver(feed, &ids).await;
        ids
    }

    async fn store(&self, ids: &[Uuid], titles: &[String]) {
        sqlx::query(
            "INSERT INTO app.items (id, content_hash, title, body_clean, published_at)
             SELECT id, sha256(uuid_send(id)), title, 'Body.', now()
             FROM unnest($1::uuid[], $2::text[]) AS new (id, title)",
        )
        .bind(ids)
        .bind(titles)
        .execute(&mut connect("postgres").await)
        .await
        .unwrap();
    }

    async fn deliver(&self, feed: Uuid, ids: &[Uuid]) {
        let mut after = Some(Uuid::nil());
        while let Some(from) = after {
            after = sqlx::query_scalar("SELECT app.deliver($1, $2, $3, 100)")
                .bind(feed)
                .bind(ids)
                .bind(from)
                .fetch_one(&self.worker)
                .await
                .unwrap();
        }
    }
}

async fn execute(sql: &str) {
    sqlx::query(AssertSqlSafe(sql))
        .execute(&mut connect("postgres").await)
        .await
        .unwrap();
}

async fn number(sql: &str) -> i64 {
    sqlx::query_scalar(AssertSqlSafe(format!("SELECT ({sql})::bigint")))
        .fetch_one(&mut connect("postgres").await)
        .await
        .unwrap()
}

async fn count(from: &str) -> i64 {
    number(&format!("SELECT count(*) FROM {from}")).await
}

impl Tenant {
    async fn begin(&self) -> TenantTx {
        TenantTx::begin(&self.web, self.id).await.unwrap()
    }

    async fn subscribe(&self, url: &str, allowlisted: bool) -> Uuid {
        let mut tx = self.begin().await;
        let feed = subscriptions::add(&mut tx, url, allowlisted).await.unwrap();
        tx.commit().await.unwrap();
        feed
    }

    async fn keywords(&self, keywords: &[&str]) {
        let keywords: Vec<String> = keywords.iter().map(|word| (*word).to_owned()).collect();
        let mut tx = self.begin().await;
        settings::set_keywords(&mut tx, &keywords).await.unwrap();
        tx.commit().await.unwrap();
    }

    async fn own_model(&self, endpoint: &str) {
        let mut tx = self.begin().await;
        settings::set_model(
            &mut tx,
            &key_ring(),
            endpoint,
            "own-model",
            &"own-key".into(),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    async fn own_status(&self) -> Option<String> {
        let status = settings::model(&mut self.begin().await).await.unwrap();
        status.own.unwrap().last_error
    }

    async fn inbox(&self) -> Vec<Item> {
        inbox::list(&mut self.begin().await, Filter::default())
            .await
            .unwrap()
    }

    /// State, tier, priority and score of the only item.
    async fn only(&self) -> (String, Option<String>, Option<i16>, Option<i16>) {
        let mut inbox = self.inbox().await;
        assert_eq!(inbox.len(), 1);
        let item = inbox.remove(0);
        (item.state, item.tier, item.priority, item.score)
    }

    async fn calls(&self) -> i64 {
        let calls = settings::model(&mut self.begin().await)
            .await
            .unwrap()
            .calls_today;
        calls.into()
    }

    async fn has_used(&self, calls: i32) {
        execute(&format!(
            "INSERT INTO app.model_usage VALUES ('{}', app.today(), {calls})
             ON CONFLICT (tenant_id, day) DO UPDATE SET calls = EXCLUDED.calls",
            self.id
        ))
        .await;
    }
}

fn scored(
    state: &str,
    tier: Option<&str>,
    priority: i16,
    score: i16,
) -> (String, Option<String>, Option<i16>, Option<i16>) {
    (
        state.to_owned(),
        tier.map(ToOwned::to_owned),
        Some(priority),
        Some(score),
    )
}

const URL: &str = "https://blog.example/feed";

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn an_item_is_classified_once_and_scored_for_each_tenant() {
    let world = World::new().await;
    world.model.answers(|_| {
        Ok(json!({
            "tier": "vulnerability", "priority_hint": "P1", "score": 99,
            "entities": [{ "kind": "product", "value": "Examplix" }, { "kind": "cve", "value": "CVE-2026-1" }],
            "summary": "Examplix has a flaw.",
        }))
    });
    let (a, b, stranger) = (
        world.tenant().await,
        world.tenant().await,
        world.tenant().await,
    );
    let feed = a.subscribe(URL, false).await;
    b.subscribe(URL, false).await;
    b.keywords(&["Examplix", "body", "absent"]).await;
    let ids = world.publish(feed, &["Flaw in Examplix"]).await;
    assert_eq!(a.only().await, ("waiting".to_owned(), None, None, None));

    // One tenant per page, so paging is covered too.
    let classifier = world.classifier().for_tests(reqwest::Client::new(), 1);
    assert_eq!(classifier.run_due(Work::Scoring).await.unwrap(), 0);
    assert_eq!(classifier.run_due(Work::Shared).await.unwrap(), 1);
    assert_eq!(
        a.only().await,
        scored("classified", Some("vulnerability"), 2, 55)
    );
    assert_eq!(
        b.only().await,
        scored("classified", Some("vulnerability"), 1, 85)
    );
    let item = &a.inbox().await[0];
    assert_eq!(item.summary.as_deref(), Some("Examplix has a flaw."));
    let detail = inbox::detail(&mut a.begin().await, item.id).await.unwrap();
    assert_eq!(
        detail.entities,
        Some(json!([{ "kind": "product", "value": "Examplix" }]))
    );
    assert_eq!(
        count("app.classifications WHERE model_version = 'shared-model' AND prompt_version = 1")
            .await,
        1
    );
    assert_eq!(a.calls().await + b.calls().await, 1);
    assert_eq!(count("app.classification_jobs").await, 0);

    // Later subscribers need no call, and no quota.
    for used in [50, 0] {
        let late = world.tenant().await;
        late.has_used(used).await;
        late.subscribe(URL, false).await;
        world.deliver(feed, &ids).await;
        assert_eq!(classifier.run_due(Work::Shared).await.unwrap(), 0);
        assert_eq!(classifier.run_due(Work::Scoring).await.unwrap(), 1);
        assert_eq!(
            late.only().await,
            scored("classified", Some("vulnerability"), 2, 55)
        );
        assert_eq!(late.calls().await, i64::from(used));
    }
    assert_eq!(world.model.calls(), 1);
    assert!(stranger.inbox().await.is_empty());
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn allowlisted_feeds_skip_the_model() {
    let world = World::new().await;
    let (fan, other) = (world.tenant().await, world.tenant().await);
    let feed = fan.subscribe(URL, true).await;
    let ids = world.publish(feed, &["tier:other Party"]).await;
    assert_eq!(count("app.classification_jobs").await, 0);
    assert_eq!(fan.only().await, scored("allowlisted", None, 1, 100));

    // The same item may wait for a model elsewhere, and be promoted.
    let mixed = other.subscribe("https://mixed.example/feed", false).await;
    world.deliver(mixed, &ids).await;
    assert_eq!(other.only().await.0, "waiting");
    let trusted = other.subscribe("https://trusted.example/feed", true).await;
    world.deliver(trusted, &ids).await;
    assert_eq!(other.only().await, scored("allowlisted", None, 1, 100));
    // And never back.
    world.deliver(mixed, &ids).await;
    assert_eq!(other.only().await.0, "allowlisted");

    // Nobody waits for the job now, so no call is made for it.
    assert_eq!(world.classifier().run_due(Work::Shared).await.unwrap(), 0);
    assert_eq!(count("app.classification_jobs").await, 1);
    sqlx::query("SELECT app.purge_expired()")
        .execute(&world.worker)
        .await
        .unwrap();
    assert_eq!(count("app.classification_jobs").await, 0);
    assert_eq!(world.model.calls(), 0);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn the_daily_quota_is_never_exceeded() {
    let world = World::new().await;
    let (poor, rich) = (world.tenant().await, world.tenant_on("pro").await);
    let feed = poor.subscribe(URL, false).await;
    // Not within one claim either, whether few items are due or many.
    for due in [4, 30] {
        poor.has_used(48).await;
        world.publish(feed, &vec!["x"; due]).await;
        let claim =
            "SELECT count(*) FROM app.claim_calls(false, 10, gen_random_uuid(), '1 minute')";
        let taken: i64 = sqlx::query_scalar(claim)
            .fetch_one(&world.worker)
            .await
            .unwrap();
        assert_eq!((taken, poor.calls().await), (2, 50));
        execute("DELETE FROM app.items WHERE title NOT LIKE 'Sample:%'").await;
    }
    poor.has_used(48).await;
    world.publish(feed, &["a", "b", "c", "d"]).await;
    let classifier = world.classifier();
    assert_eq!(classifier.run_due(Work::Shared).await.unwrap(), 2);
    assert_eq!((poor.calls().await, world.model.calls()), (50, 2));
    assert_eq!(classifier.run_due(Work::Scoring).await.unwrap(), 2);
    let states = poor.inbox().await;
    let without: Vec<_> = states
        .iter()
        .filter(|item| item.state == "unclassified")
        .collect();
    assert_eq!(without.len(), 2);
    // Not knowing puts an item in the middle, not out of sight.
    assert!(without.iter().all(|item| item.priority == Some(3)));

    // Somebody who can pay does, and everyone who waits gets the result.
    rich.subscribe(URL, false).await;
    rich.has_used(10).await;
    let ids = world.publish(feed, &["e"]).await;
    assert_eq!(classifier.run_due(Work::Scoring).await.unwrap(), 0);
    assert_eq!(classifier.run_due(Work::Shared).await.unwrap(), 1);
    assert_eq!((poor.calls().await, rich.calls().await), (50, 11));
    let item = poor
        .inbox()
        .await
        .into_iter()
        .find(|item| item.id == ids[0]);
    assert_eq!(item.unwrap().state, "classified");
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_flood_does_not_keep_other_tenants_waiting() {
    let world = World::new().await;
    let (noisy, quiet) = (world.tenant_on("pro").await, world.tenant_on("pro").await);
    let flood = noisy.subscribe(URL, false).await;
    let trickle = quiet.subscribe("https://quiet.example/feed", false).await;
    let titles: Vec<String> = (0..300).map(|n| format!("noisy {n}")).collect();
    let titles: Vec<&str> = titles.iter().map(String::as_str).collect();
    world.publish(flood, &titles).await;
    world
        .publish(trickle, &["quiet 1", "quiet 2", "quiet 3"])
        .await;
    let mut turns = Vec::new();
    for _ in 0..6 {
        // One at a time, as a busy worker does.
        let title: String = sqlx::query_scalar(
            "SELECT i.title FROM app.claim_calls(false, 1, gen_random_uuid(), '1 minute') c
             JOIN app.items i ON i.id = c.item",
        )
        .fetch_one(&world.worker)
        .await
        .unwrap();
        turns.push(title.starts_with("quiet"));
    }
    for pair in turns.chunks(2) {
        assert_ne!(pair[0], pair[1], "they do not take turns: {turns:?}");
    }
    // With a tenant's oldest 200 in progress or postponed, the rest still moves.
    for (most, taken) in [(197, 197), (4, 4), (4, 4)] {
        let claimed: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM app.claim_calls(false, $1, gen_random_uuid(), '1 minute')",
        )
        .bind(most)
        .fetch_one(&world.worker)
        .await
        .unwrap();
        assert_eq!(claimed, taken);
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn unusable_answers_are_retried_and_then_parked() {
    let world = World::new().await;
    let tenant = world.tenant().await;
    let feed = tenant.subscribe(URL, false).await;
    world.model.answers(|item| {
        Ok(if item.contains("cursed") {
            json!("Sure, P1!")
        } else {
            verdict(item)
        })
    });
    world.publish(feed, &["cursed"]).await;
    let classifier = world.classifier();
    for calls in 1..=3 {
        assert_eq!(tenant.only().await.0, "waiting");
        assert_eq!(classifier.run_due(Work::Shared).await.unwrap(), 1);
        assert_eq!(tenant.calls().await, calls);
        assert_eq!(
            classifier.run_due(Work::Shared).await.unwrap(),
            0,
            "no pause between attempts"
        );
        execute("UPDATE app.classification_jobs SET next_attempt_at = now()").await;
    }
    assert_eq!(tenant.only().await, scored("failed", None, 3, 30));
    let parked = "app.failed_classification
                  WHERE attempts = 3 AND error = 'not in the required format'";
    assert_eq!(count(parked).await, 1);
    assert_eq!(count("app.classification_jobs").await, 0);

    world.publish(feed, &["fine"]).await;
    classifier.run_due(Work::Shared).await.unwrap();
    let states: Vec<String> = tenant
        .inbox()
        .await
        .into_iter()
        .map(|item| item.state)
        .collect();
    assert_eq!(states, ["classified", "failed"]);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_refused_question_is_not_the_items_fault() {
    let world = World::new().await;
    let tenant = world.tenant().await;
    let feed = tenant.subscribe(URL, false).await;
    world.model.answers(|_| Err(400));
    world.publish(feed, &["a"]).await;
    let classifier = world.classifier();
    for _ in 0..5 {
        assert_eq!(classifier.run_due(Work::Shared).await.unwrap(), 1);
        execute("UPDATE app.classification_jobs SET next_attempt_at = now()").await;
    }
    assert_eq!(
        tenant.only().await,
        ("waiting".to_owned(), None, Some(3), Some(30))
    );
    assert_eq!(count("app.failed_classification").await, 0);
    world.model.answers(|item| Ok(verdict(item)));
    classifier.run_due(Work::Shared).await.unwrap();
    assert_eq!(tenant.only().await.0, "classified");
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn an_item_that_crashes_workers_is_parked() {
    let world = World::new().await;
    let tenant = world.tenant().await;
    let feed = tenant.subscribe(URL, false).await;
    world.publish(feed, &["a"]).await;
    for _ in 0..3 {
        // Taken, and never heard of again.
        let lost = "SELECT count(*) FROM app.claim_calls(false, 1, gen_random_uuid(), '0 seconds')";
        let taken: i64 = sqlx::query_scalar(lost)
            .fetch_one(&world.worker)
            .await
            .unwrap();
        assert_eq!(taken, 1);
    }
    assert_eq!(world.classifier().run_due(Work::Shared).await.unwrap(), 1);
    assert_eq!(world.model.calls(), 0);
    assert_eq!(tenant.only().await, scored("failed", None, 3, 30));
    assert_eq!(
        count("app.failed_classification WHERE error = 'abandoned'").await,
        1
    );
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn an_outage_costs_nothing_but_time() {
    let world = World::new().await;
    let tenant = world.tenant().await;
    let feed = tenant.subscribe(URL, false).await;
    world.model.answers(|_| Err(503));
    let titles: Vec<String> = (0..20).map(|n| format!("tier:exploited {n}")).collect();
    world
        .publish(feed, &titles.iter().map(String::as_str).collect::<Vec<_>>())
        .await;
    let classifier = world.classifier();
    // One call finds out. The others are not even tried.
    assert_eq!(classifier.run_due(Work::Shared).await.unwrap(), 1);
    assert_eq!(classifier.run_due(Work::Scoring).await.unwrap(), 19);
    assert_eq!(world.model.calls(), 1);
    assert_eq!(tenant.calls().await, 0);
    for item in tenant.inbox().await {
        assert_eq!(
            (item.state.as_str(), item.priority),
            ("waiting", Some(3)),
            "no provisional score"
        );
    }
    let postponed = "app.classification_jobs WHERE attempts = 0 AND outages = 1
                     AND next_attempt_at BETWEEN now() + interval '20 seconds' AND now() + interval '31 seconds'";
    assert_eq!(count(postponed).await, 20);

    world.model.answers(|item| Ok(verdict(item)));
    classifier.resume();
    execute("UPDATE app.classification_jobs SET next_attempt_at = now()").await;
    assert_eq!(classifier.run_due(Work::Scoring).await.unwrap(), 0);
    assert_eq!(classifier.run_due(Work::Shared).await.unwrap(), 20);
    for item in tenant.inbox().await {
        assert_eq!(
            (item.state.as_str(), item.priority),
            ("classified", Some(1))
        );
    }

    // After a day, it is over.
    world.model.answers(|_| Err(503));
    world.publish(feed, &["late"]).await;
    execute("UPDATE app.classification_jobs SET created_at = now() - interval '25 hours'").await;
    classifier.run_due(Work::Shared).await.unwrap();
    assert_eq!(count("app.failed_classification").await, 1);
    assert_eq!(count("app.classification_jobs").await, 0);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn without_a_model_items_are_still_scored() {
    let world = World::new().await;
    let tenant = world.tenant().await;
    let feed = tenant.subscribe(URL, false).await;
    tenant.keywords(&["kernel", "heap"]).await;
    world.publish(feed, &["Heap overflow in a kernel"]).await;
    let classifier = Classifier::new(world.worker.clone(), key_ring(), None).unwrap();
    assert_eq!(classifier.run_due(Work::Shared).await.unwrap(), 0);
    assert_eq!(classifier.run_due(Work::Scoring).await.unwrap(), 1);
    assert_eq!(tenant.only().await, scored("unclassified", None, 2, 60));
    assert_eq!(tenant.calls().await, 0);
}

/// A classifier that reaches tenants' models at `own`, which has a certificate
/// for `model.example`.
fn with_own(world: &World, own: &FakeModel, authority: &Authority) -> Classifier {
    let address = own.address;
    let client = feed_fetch::unguarded(move |name| (name == "model.example").then_some(address))
        .tls_certs_only([Certificate::from_pem(authority.pem().as_bytes()).unwrap()])
        .https_only(true)
        .build()
        .unwrap();
    world.classifier().for_tests(client, 100)
}

const OWN: &str = "https://model.example/v1";

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn an_own_model_speaks_only_to_its_tenant() {
    let world = World::new().await;
    let authority = Authority::new();
    let own = FakeModel::with_tls(authority.server("model.example", None)).await;
    own.answers(|_| Ok(verdict("tier:exploited")));
    let (owner, other) = (world.tenant_on("pro").await, world.tenant().await);
    owner.own_model(OWN).await;
    let feed = owner.subscribe(URL, false).await;
    other.subscribe(URL, false).await;
    world.publish(feed, &["tier:news Things"]).await;
    let classifier = with_own(&world, &own, &authority);
    assert_eq!(classifier.run_due(Work::Own).await.unwrap(), 1);
    assert_eq!(
        owner.only().await,
        scored("classified", Some("exploited"), 1, 80)
    );
    assert_eq!(other.only().await.0, "waiting");
    assert_eq!(classifier.run_due(Work::Shared).await.unwrap(), 1);
    assert_eq!(
        other.only().await,
        scored("classified", Some("news"), 4, 15)
    );
    assert_eq!(owner.only().await.1.as_deref(), Some("exploited"));
    assert_eq!((owner.calls().await, other.calls().await), (1, 1));
    {
        let requests = own.requests.lock().unwrap();
        assert!(
            requests[0]
                .headers
                .contains("authorization: Bearer own-key")
        );
        assert_eq!(requests[0].body["model"], "own-model");
    }

    // Two calls at a time, so that a slow one cannot take every slot.
    world.publish(feed, &["a", "b", "c", "d"]).await;
    let claimed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app.claim_calls(true, 8, gen_random_uuid(), '1 minute')",
    )
    .fetch_one(&world.worker)
    .await
    .unwrap();
    assert_eq!(claimed, 2);
    execute("UPDATE app.classification_jobs SET leased_until = NULL").await;

    // An outage concerns nobody else.
    own.answers(|_| Err(401));
    let before = own.calls();
    classifier.run_due(Work::Own).await.unwrap();
    classifier.run_due(Work::Scoring).await.unwrap();
    assert_eq!(own.calls(), before + 1);
    assert_eq!(owner.own_status().await.as_deref(), Some("http_401"));
    assert_eq!(classifier.run_due(Work::Shared).await.unwrap(), 4);

    // The free plan has no own model, and neither has a tenant who removed it.
    execute(&format!(
        "UPDATE app.tenants SET plan = 'free' WHERE id = '{}'",
        owner.id
    ))
    .await;
    execute("UPDATE app.classification_jobs SET next_attempt_at = now()").await;
    assert_eq!(classifier.run_due(Work::Own).await.unwrap(), 0);
    assert_eq!(classifier.run_due(Work::Scoring).await.unwrap(), 4);
    world.publish(feed, &["tier:tooling e"]).await;
    classifier.run_due(Work::Shared).await.unwrap();
    assert_eq!(owner.inbox().await[0].tier.as_deref(), Some("tooling"));
    assert_eq!(own.calls(), before + 1);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn an_own_model_cannot_be_inside_our_network() {
    let world = World::new().await;
    let authority = Authority::new();
    let inside = FakeModel::with_tls(authority.server("localhost", None)).await;
    let tenant = world.tenant_on("team").await;
    // Settings that got past the check on saving. A name that merely leads
    // inside is tested in `worker.rs`.
    tenant.own_model(OWN).await;
    let feed = tenant.subscribe(URL, false).await;
    for host in ["localhost", "127.0.0.1", "[::1]"] {
        execute(&format!(
            "UPDATE app.model_settings SET down_until = NULL, last_error = NULL,
                 endpoint = 'https://{host}:{}/v1' WHERE tenant_id = '{}'",
            inside.address.port(),
            tenant.id
        ))
        .await;
        world.publish(feed, &[host]).await;
        assert_eq!(world.classifier().run_due(Work::Own).await.unwrap(), 1);
        let error = tenant.own_status().await.unwrap();
        assert_eq!(error, "not_allowed", "{host}");
    }
    assert_eq!(
        inside.connections.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn the_api_key_is_stored_sealed() {
    let world = World::new().await;
    let tenant = world.tenant_on("pro").await;
    tenant.own_model(OWN).await;
    let row: String = sqlx::query_scalar("SELECT s::text || encode(s.api_key, 'escape') FROM app.model_settings s WHERE tenant_id = $1")
        .bind(tenant.id)
        .fetch_one(&mut connect("postgres").await)
        .await
        .unwrap();
    assert!(
        row.contains("own-model") && !row.contains("own-key"),
        "{row}"
    );
}

/// Runs a worker of its own, like another process would.
fn spawn(world: &World, stopping: &watch::Receiver<bool>) -> Vec<tokio::task::JoinHandle<()>> {
    let classifier = Arc::new(world.classifier());
    [(Work::Scoring, 4), (Work::Shared, 4)]
        .map(|(work, slots)| tokio::spawn(classifier.clone().run(work, slots, stopping.clone())))
        .into()
}

async fn wait_until_done() {
    let deadline = Instant::now() + Duration::from_secs(60);
    while count("app.tenant_items WHERE state = 'waiting'").await > 0 {
        assert!(Instant::now() < deadline, "items are still waiting");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn nothing_is_lost_when_deliveries_and_results_cross() {
    let world = World::new().await;
    let mut tenants = Vec::new();
    for _ in 0..12 {
        tenants.push(world.tenant_on("pro").await);
    }
    let ids: Vec<Uuid> = (0..60).map(|_| Uuid::new_v4()).collect();
    let titles: Vec<String> = ids.iter().map(ToString::to_string).collect();
    world.store(&ids, &titles).await;
    let (stop, stopping) = watch::channel(false);
    let mut workers = spawn(&world, &stopping);
    workers.extend(spawn(&world, &stopping));
    // The same items reach one more tenant each time, while they are classified.
    for (n, tenant) in tenants.iter().enumerate() {
        let feed = tenant
            .subscribe(&format!("https://f{n}.example/feed"), false)
            .await;
        world.deliver(feed, &ids).await;
    }
    wait_until_done().await;
    assert_eq!(
        count("app.tenant_items WHERE state = 'classified'").await,
        12 * 60
    );
    assert_eq!(world.model.calls(), 60);
    assert_eq!(number("SELECT sum(calls) FROM app.model_usage").await, 60);
    stop.send_replace(true);
    for worker in workers {
        worker.await.unwrap();
    }
}

/// `late` gets the item while its job is being finished for `early`.
async fn one_early_one_late(world: &World) -> (Tenant, Tenant, Uuid, Uuid) {
    let (early, late) = (world.tenant().await, world.tenant().await);
    let feed = early.subscribe(URL, false).await;
    let ids = world.publish(feed, &["a"]).await;
    late.subscribe(URL, false).await;
    (early, late, feed, ids[0])
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_delivery_just_before_the_job_ends_is_noticed() {
    let world = World::new().await;
    let (early, late, feed, item) = one_early_one_late(&world).await;
    // Stops the worker right before it finishes the job.
    let mut db = connect("postgres").await;
    let mut block = db.begin().await.unwrap();
    let classifier = Arc::new(world.classifier());
    let claimer = classifier.clone();
    world.model.takes(Duration::from_millis(300));
    let running = tokio::spawn(async move { claimer.run_due(Work::Shared).await.unwrap() });
    while world.model.calls() == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    sqlx::query("SELECT FROM app.classification_jobs FOR UPDATE")
        .execute(&mut *block)
        .await
        .unwrap();
    while early.only().await.0 == "waiting" {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    sqlx::query("SELECT app.deliver_to(ARRAY[$1], $2, ARRAY[$3])")
        .bind(late.id)
        .bind(feed)
        .bind(item)
        .execute(&mut *block)
        .await
        .unwrap();
    block.commit().await.unwrap();
    running.await.unwrap();
    assert_eq!(late.only().await.0, "classified");
    assert_eq!(count("app.classification_jobs").await, 0);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_job_does_not_end_during_a_delivery() {
    let world = World::new().await;
    let (early, late, feed, item) = one_early_one_late(&world).await;
    let classifier = Arc::new(world.classifier());
    let claimer = classifier.clone();
    world.model.takes(Duration::from_millis(300));
    let running = tokio::spawn(async move { claimer.run_due(Work::Shared).await.unwrap() });
    while world.model.calls() == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut db = connect("postgres").await;
    let mut delivery = db.begin().await.unwrap();
    sqlx::query("SELECT app.deliver_to(ARRAY[$1], $2, ARRAY[$3])")
        .bind(late.id)
        .bind(feed)
        .bind(item)
        .execute(&mut *delivery)
        .await
        .unwrap();
    while early.only().await.0 == "waiting" {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Time to finish the job, if nothing prevented it.
    tokio::time::sleep(Duration::from_millis(300)).await;
    delivery.commit().await.unwrap();
    running.await.unwrap();
    assert_eq!(late.only().await.0, "classified");
    assert_eq!(count("app.classification_jobs").await, 0);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_stopping_worker_gives_its_jobs_back() {
    let world = World::new().await;
    let tenant = world.tenant().await;
    let feed = tenant.subscribe(URL, false).await;
    world.model.takes(Duration::from_secs(60));
    world.publish(feed, &["a", "b"]).await;
    let classifier = Arc::new(world.classifier());
    let (stop, stopping) = watch::channel(false);
    let running = tokio::spawn(classifier.clone().run(Work::Shared, 4, stopping));
    while world.model.calls() < 2 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(tenant.calls().await, 2);
    stop.send_replace(true);
    tokio::time::timeout(Duration::from_secs(5), running)
        .await
        .unwrap()
        .unwrap();
    classifier.release().await.unwrap();
    assert_eq!(tenant.calls().await, 0);
    assert_eq!(
        count("app.classification_jobs WHERE attempts = 0 AND lease IS NULL").await,
        2
    );

    world.model.takes(Duration::ZERO);
    assert_eq!(world.classifier().run_due(Work::Shared).await.unwrap(), 2);
}
