//! Notifications against real Postgres and pgBouncer. A local server plays both
//! ntfy and the tenants' webhooks. Run with `scripts/test-db.sh`.
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use data_encoding::HEXLOWER;
use feed_common::config::Env;
use feed_crypto::Purpose;
use feed_db::{TenantTx, keystore};
use feed_push::{
    Channel, Pusher,
    settings::{self, Push, PushError},
};
use feed_testing::{connect, key_ring, pool};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::{AssertSqlSafe, PgPool};
use tokio::{
    net::TcpListener,
    sync::{Mutex as AsyncMutex, MutexGuard},
};
use uuid::Uuid;

/// Whatever is due is sent, so these tests take turns.
static TURN: AsyncMutex<()> = AsyncMutex::const_new(());

const HOOK: &str = "https://hook.test/in?key=1";

#[derive(Clone, Debug)]
struct Request {
    host: String,
    uri: String,
    headers: HeaderMap,
    body: Bytes,
}

impl Request {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

#[derive(Clone, Default)]
struct Outside {
    requests: Arc<Mutex<Vec<Request>>>,
    /// What to answer instead of 200, by host.
    answers: Arc<Mutex<HashMap<String, (StatusCode, HeaderMap)>>>,
}

async fn receive(
    State(outside): State<Outside>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let host = headers["host"].to_str().unwrap();
    let host = host.split(':').next().unwrap().to_owned();
    let answer = outside.answers.lock().unwrap().get(&host).cloned();
    outside.requests.lock().unwrap().push(Request {
        host,
        uri: uri.to_string(),
        headers,
        body,
    });
    answer.unwrap_or_default().into_response()
}

struct World {
    web: PgPool,
    pusher: Pusher,
    outside: Outside,
    _turn: MutexGuard<'static, ()>,
}

fn env(key: &str) -> Option<String> {
    match key {
        "FEED_PUBLIC_URL" => Some("https://feed.test/".to_owned()),
        // Without TLS, since the server below has none.
        "FEED_NTFY_URL" => Some("http://ntfy.test/".to_owned()),
        _ => None,
    }
}

impl World {
    async fn new() -> Self {
        let turn = TURN.lock().await;
        for rows in [
            "app.feeds WHERE url <> 'sample:'",
            "app.items WHERE title NOT LIKE 'Sample:%'",
            "app.push_schedule",
            "pgmq.q_push",
        ] {
            execute(&format!("DELETE FROM {rows}")).await;
        }
        let outside = Outside::default();
        let router = Router::new().fallback(receive).with_state(outside.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });
        let worker = pool("feed_worker").await;
        let pusher = Pusher::from_env(&Env::from_fn(env), worker, key_ring()).unwrap();
        Self {
            web: pool("feed_web").await,
            pusher: pusher.for_tests(plain(address)),
            outside,
            _turn: turn,
        }
    }

    async fn tenant(&self, plan: &str) -> Tenant {
        let id = Uuid::new_v4();
        let mut tx = TenantTx::begin(&self.web, id).await.unwrap();
        sqlx::query("INSERT INTO app.tenants (id, slug, name) VALUES ($1, $2, 'Test')")
            .bind(id)
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .unwrap();
        keystore::create(&mut tx, &key_ring()).await.unwrap();
        tx.commit().await.unwrap();
        execute(&format!(
            "UPDATE app.tenants SET plan = '{plan}' WHERE id = '{id}'"
        ))
        .await;
        let feed = Uuid::new_v4();
        execute(&format!(
            "INSERT INTO app.feeds (id, url, adapter, host, title)
             VALUES ('{feed}', 'https://{feed}.test/', 'rss', 'x', 'The source');
             INSERT INTO app.subscriptions (tenant_id, feed_id, created_at)
             VALUES ('{id}', '{feed}', now() - interval '1 day')"
        ))
        .await;
        Tenant {
            id,
            feed,
            web: self.web.clone(),
        }
    }

    /// Sends what is due and returns what arrived.
    async fn push(&self) -> Vec<Request> {
        self.pusher.run_once().await.unwrap();
        std::mem::take(&mut *self.outside.requests.lock().unwrap())
    }

    fn answer(&self, host: &str, status: u16, headers: &[(&'static str, &'static str)]) {
        let headers = headers
            .iter()
            .map(|(name, value)| (name.parse().unwrap(), value.parse().unwrap()));
        let answer = (StatusCode::from_u16(status).unwrap(), headers.collect());
        self.outside
            .answers
            .lock()
            .unwrap()
            .insert(host.to_owned(), answer);
    }
}

/// Sends requests for any name to `address`, over plain HTTP.
fn plain(address: SocketAddr) -> reqwest::Client {
    feed_fetch::unguarded(move |_| Some(address))
        .build()
        .unwrap()
}

struct Tenant {
    id: Uuid,
    feed: Uuid,
    web: PgPool,
}

impl Tenant {
    async fn begin(&self) -> TenantTx {
        TenantTx::begin(&self.web, self.id).await.unwrap()
    }

    async fn topic(&self) -> String {
        let mut tx = self.begin().await;
        let topic = settings::create_topic(&mut tx, &key_ring()).await.unwrap();
        tx.commit().await.unwrap();
        topic
    }

    /// The server here speaks no TLS, so the address that is stored is changed
    /// to one that would have been refused.
    async fn hook(&self) -> String {
        let mut tx = self.begin().await;
        let secret = settings::set_webhook(&mut tx, &key_ring(), HOOK)
            .await
            .unwrap();
        let plain = json!({ "url": HOOK.replace("https", "http"), "secret": secret });
        let (ring, plain) = (key_ring(), plain.to_string());
        let sealed = keystore::seal(&mut tx, &ring, Purpose::PushWebhook, plain.as_bytes())
            .await
            .unwrap();
        tx.commit().await.unwrap();
        sqlx::query(
            "UPDATE app.push_channels SET address = $2 WHERE tenant_id = $1 AND kind = 'webhook'",
        )
        .bind(self.id)
        .bind(sealed)
        .execute(&mut connect("postgres").await)
        .await
        .unwrap();
        secret
    }

    async fn status(&self) -> Push {
        settings::push(&mut self.begin().await, Uuid::nil())
            .await
            .unwrap()
    }

    /// An item that is delivered like one of a poll, and then scored.
    async fn item(&self, title: &str, priority: i16) -> Uuid {
        let item = self.deliver(title, "now()").await;
        self.score(item, priority).await;
        item
    }

    async fn deliver(&self, title: &str, published: &str) -> Uuid {
        let item = Uuid::new_v4();
        execute(&format!(
            "INSERT INTO app.items (id, content_hash, url, title, body_clean, published_at)
             VALUES ('{item}', uuid_send('{item}'), 'https://a.example/{title}', '{title}', 'Text.', {published})"
        ))
        .await;
        let mut db = connect("feed_worker").await;
        sqlx::query("SELECT app.deliver($1, ARRAY[$2], $3, 1000)")
            .bind(self.feed)
            .bind(item)
            .bind(Uuid::nil())
            .execute(&mut db)
            .await
            .unwrap();
        item
    }

    async fn score(&self, item: Uuid, priority: i16) {
        let mut db = connect("feed_worker").await;
        sqlx::query(
            "SELECT app.apply_scores($1, 'classified', ARRAY[$2], ARRAY[$3], ARRAY[50::smallint])",
        )
        .bind(item)
        .bind(self.id)
        .bind(priority)
        .execute(&mut db)
        .await
        .unwrap();
    }

    /// As if `interval` had passed for what this tenant waits for.
    async fn wait(&self, interval: &str) {
        let id = self.id;
        execute(&format!(
            "UPDATE app.push_schedule SET next_alert_at = next_alert_at - interval '{interval}',
                 next_daily_at = next_daily_at - interval '{interval}',
                 next_weekly_at = next_weekly_at - interval '{interval}' WHERE tenant_id = '{id}';
             UPDATE pgmq.q_push SET vt = vt - interval '{interval}',
                 enqueued_at = enqueued_at - interval '{interval}' WHERE message->>'tenant' = '{id}'"
        ))
        .await;
    }
}

async fn execute(sql: &str) {
    let mut db = connect("postgres").await;
    sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
        .execute(&mut db)
        .await
        .unwrap();
}

async fn queued() -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM pgmq.q_push")
        .fetch_one(&mut connect("postgres").await)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn p1_is_pushed_at_once_and_only_once() {
    let world = World::new().await;
    let tenant = world.tenant("free").await;
    let topic = tenant.topic().await;
    let first = tenant.item("first", 1).await;
    tenant.item("second-rate", 2).await;

    let sent = world.push().await;
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(
        (sent[0].host.as_str(), sent[0].uri.as_str()),
        ("ntfy.test", "/")
    );
    let body = sent[0].json();
    assert_eq!(
        (&body["topic"], &body["title"]),
        (&json!(topic), &json!("P1: first"))
    );
    assert_eq!(
        body["click"],
        format!("https://feed.test/app/item?id={first}")
    );
    assert!(
        tenant
            .status()
            .await
            .ntfy
            .unwrap()
            .last_success_at
            .is_some()
    );

    // Scored again, or from a second source: not news.
    execute(&format!(
        "UPDATE app.tenant_items SET state = 'waiting' WHERE item_id = '{first}'"
    ))
    .await;
    tenant.score(first, 1).await;
    // What follows is collected for a minute.
    tenant.item("third", 1).await;
    tenant.item("fourth", 1).await;
    assert!(world.push().await.is_empty());
    tenant.wait("1 minute").await;
    let sent = world.push().await;
    assert_eq!(sent.len(), 1);
    let body = sent[0].json();
    assert_eq!(body["title"], "2 items are P1");
    let message = body["message"].as_str().unwrap();
    assert!(
        message.contains("third (The source)") && !message.contains("first"),
        "{message}"
    );
    tenant.wait("1 hour").await;
    assert!(world.push().await.is_empty());
    assert_eq!(queued().await, 0);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn what_is_old_or_done_with_is_not_pushed() {
    let world = World::new().await;
    let tenant = world.tenant("free").await;
    // Nobody can be told yet, so this one is not kept for later.
    tenant.item("before", 1).await;
    tenant.topic().await;
    let old = tenant.deliver("old", "now() - interval '8 days'").await;
    tenant.score(old, 1).await;
    let archived = tenant.item("archived", 1).await;
    let mut tx = tenant.begin().await;
    sqlx::query("UPDATE app.tenant_items SET status = 'archived' WHERE item_id = $1")
        .bind(archived)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(world.push().await.is_empty());

    // What a source has to tell at first was there before.
    let other = world.tenant("free").await;
    other.topic().await;
    execute(&format!(
        "UPDATE app.subscriptions SET created_at = now() WHERE tenant_id = '{}'",
        other.id
    ))
    .await;
    other.item("backlog", 1).await;
    assert!(world.push().await.is_empty());
    other.item("news", 1).await;
    assert_eq!(world.push().await.len(), 1);
    assert_eq!(queued().await, 0);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn allowlisted_sources_need_no_score_to_be_pushed() {
    let world = World::new().await;
    let tenant = world.tenant("free").await;
    tenant.topic().await;
    execute(&format!(
        "UPDATE app.subscriptions SET allowlisted = true WHERE tenant_id = '{}'",
        tenant.id
    ))
    .await;
    tenant.deliver("trusted", "now()").await;
    let sent = world.push().await;
    assert_eq!(sent[0].json()["title"], "P1: trusted");
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn too_many_alerts_are_held_back() {
    let world = World::new().await;
    let tenant = world.tenant("free").await;
    tenant.topic().await;
    for n in 0..16 {
        tenant.item(&format!("n{n}"), 1).await;
    }
    assert_eq!(world.push().await[0].json()["title"], "16 items are P1");
    tenant.item("later", 1).await;
    tenant.wait("14 minutes").await;
    assert!(world.push().await.is_empty());
    tenant.wait("1 minute").await;
    assert_eq!(world.push().await.len(), 1);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn webhooks_are_signed_and_follow_the_plan() {
    let world = World::new().await;
    let tenant = world.tenant("pro").await;
    let secret = tenant.hook().await;
    tenant.topic().await;
    tenant.item("a", 1).await;
    let sent = world.push().await;
    assert_eq!(sent.len(), 2);
    let hook = sent
        .iter()
        .find(|request| request.host == "hook.test")
        .unwrap();
    assert_eq!(hook.uri, "/in?key=1");
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(&hook.body);
    let signature = format!("sha256={}", HEXLOWER.encode(&mac.finalize().into_bytes()));
    assert_eq!(hook.headers["x-hub-signature-256"], signature);
    let body = hook.json();
    assert_eq!(
        (&body["type"], &body["total"]),
        (&json!("alert"), &json!(1))
    );
    assert_eq!(body["items"][0]["url"], "https://a.example/a");
    assert_eq!(body["items"][0]["source"], "The source");

    // Without the plan only ntfy is left, for what is queued already too.
    tenant.item("b", 1).await;
    tenant.wait("1 minute").await;
    sqlx::query("SELECT app.queue_pushes(1)")
        .execute(&mut connect("feed_worker").await)
        .await
        .unwrap();
    assert_eq!(queued().await, 2);
    execute(&format!(
        "UPDATE app.tenants SET plan = 'free' WHERE id = '{}'",
        tenant.id
    ))
    .await;
    let hosts: Vec<_> = world
        .push()
        .await
        .into_iter()
        .map(|request| request.host)
        .collect();
    assert_eq!(hosts, ["ntfy.test"]);

    // And nothing at all while the tenant is paused.
    execute(&format!(
        "UPDATE app.tenants SET status = 'paused' WHERE id = '{}'",
        tenant.id
    ))
    .await;
    tenant.item("c", 1).await;
    tenant.wait("1 minute").await;
    assert!(world.push().await.is_empty());
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn failures_are_shown_and_tried_again() {
    let world = World::new().await;
    let tenant = world.tenant("pro").await;
    tenant.hook().await;
    // A redirect would lead past the check of the address.
    world.answer("hook.test", 302, &[("location", "http://169.254.169.254/")]);
    tenant.item("a", 1).await;
    let sent = world.push().await;
    assert_eq!(sent.len(), 1);
    let first = sent[0].json()["id"].clone();
    let status = tenant.status().await.webhook.unwrap();
    assert_eq!(status.last_error.as_deref(), Some("http_302"));
    assert!(status.last_success_at.is_none());

    tenant.wait("1 minute").await;
    assert_eq!(world.push().await.len(), 1);
    // Twice as long after the second time.
    tenant.wait("1 minute").await;
    assert!(world.push().await.is_empty());
    world.answer("hook.test", 204, &[]);
    tenant.wait("1 minute").await;
    let sent = world.push().await;
    assert_eq!(sent[0].json()["id"], first);
    assert!(tenant.status().await.webhook.unwrap().last_error.is_none());
    assert_eq!(queued().await, 0);

    // After a day it is no news any more.
    world.answer("hook.test", 500, &[]);
    tenant.item("b", 1).await;
    tenant.wait("1 minute").await;
    assert_eq!(world.push().await.len(), 1);
    tenant.wait("23 hours").await;
    assert_eq!(world.push().await.len(), 1);
    assert_eq!(queued().await, 1);
    execute("UPDATE app.push_schedule SET next_daily_at = 'infinity', next_weekly_at = 'infinity'")
        .await;
    tenant.wait("2 hours").await;
    assert_eq!(world.push().await.len(), 1);
    assert_eq!(queued().await, 0);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn the_ntfy_servers_limit_holds_for_all_tenants() {
    let world = World::new().await;
    world.answer("ntfy.test", 429, &[("retry-after", "1200")]);
    let mut tenants = Vec::new();
    for _ in 0..3 {
        let tenant = world.tenant("free").await;
        tenant.topic().await;
        tenant.item("a", 1).await;
        tenants.push(tenant);
    }
    assert_eq!(world.push().await.len(), 1, "the others do not even try");
    assert_eq!(queued().await, 3);
    for tenant in &tenants {
        assert_eq!(
            tenant.status().await.ntfy.unwrap().last_error.as_deref(),
            Some("http_429")
        );
        tenant.wait("19 minutes").await;
    }
    assert!(world.push().await.is_empty());
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn digests_cover_what_arrived_since_the_last_one() {
    let world = World::new().await;
    let tenant = world.tenant("free").await;
    tenant.topic().await;
    for (title, priority) in [("two", 2), ("zwei", 2), ("three", 3), ("four", 4)] {
        tenant.item(title, priority).await;
    }
    let late = "UPDATE app.tenant_items SET delivered_at = now() - interval '11 minutes'";
    execute(&late.replace("11", "20")).await;
    assert!(world.push().await.is_empty());
    let due = |what: &str| {
        let sql =
            format!("UPDATE app.push_schedule SET next_{what}_at = now() - interval '1 second'");
        async move { execute(&sql).await }
    };
    due("daily").await;
    let sent = world.push().await;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].json()["title"], "Daily digest: 2 P2 items");
    assert_eq!(sent[0].json()["click"], "https://feed.test/app/digest");
    let next = tenant.status().await.schedule.unwrap();
    assert!(next.next_daily_at > time::OffsetDateTime::now_utc());
    assert_eq!(
        (next.next_daily_at.hour(), next.next_weekly_at.weekday()),
        (8, time::Weekday::Monday)
    );

    // Nothing new: no message. And what was too fresh for one comes in the next.
    let fresh = tenant.item("fresh", 2).await;
    due("daily").await;
    assert!(world.push().await.is_empty());
    execute(&format!("UPDATE app.push_schedule SET daily_from = now() - interval '12 minutes'; {late} WHERE item_id = '{fresh}'")).await;
    due("daily").await;
    assert_eq!(
        world.push().await[0].json()["title"],
        "Daily digest: 1 P2 item"
    );

    due("weekly").await;
    let body = world.push().await[0].json();
    assert_eq!(body["title"], "Weekly digest: 1 P3 item");
    assert_eq!(body["message"], "three\nText.\nThe source");
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn email_goes_to_the_members_who_want_it() {
    let world = World::new().await;
    let tenant = world.tenant("team").await;
    let (wants, other, unverified) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    for (user, verified) in [(wants, "now()"), (other, "now()"), (unverified, "NULL")] {
        execute(&format!(
            "INSERT INTO app.users (id, tenant_id, email, verified_at, push_email)
             VALUES ('{user}', '{}', '{user}@example.com', {verified}, {})",
            tenant.id,
            user == unverified
        ))
        .await;
    }
    let mut tx = tenant.begin().await;
    settings::set_email(&mut tx, wants, true).await.unwrap();
    let status = settings::push(&mut tx, wants).await.unwrap().email;
    assert_eq!((status.mine, status.members), (true, 1));
    assert!(!settings::push(&mut tx, other).await.unwrap().email.mine);
    tx.commit().await.unwrap();
    tenant.item("a", 1).await;
    assert!(world.push().await.is_empty());

    let worker = pool("feed_worker").await;
    let mut mails = Vec::new();
    for mail in feed_mail::receive(&worker, &key_ring(), 1000)
        .await
        .unwrap()
    {
        if let Some(email) = mail.email
            && email.body.contains("https://feed.test/")
        {
            feed_mail::delete(&worker, mail.id).await.unwrap();
            mails.push(email);
        }
    }
    assert_eq!(mails.len(), 1, "{mails:?}");
    assert_eq!(mails[0].to, format!("{wants}@example.com"));
    assert_eq!(mails[0].subject, "P1: a");
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_name_with_a_private_address_is_not_contacted() {
    let world = World::new().await;
    let tenant = world.tenant("pro").await;
    let mut tx = tenant.begin().await;
    for url in [
        "http://hook.test/",
        "https://10.0.0.1/",
        "https://169.254.169.254/",
        "https://[::1]/",
        "https://hook.test:8443/",
        "https://u:p@hook.test/",
        "file:///etc/passwd",
    ] {
        let refused = settings::set_webhook(&mut tx, &key_ring(), url).await;
        assert!(matches!(refused, Err(PushError::Address)), "{url}");
    }
    // Resolves to this machine.
    settings::set_webhook(&mut tx, &key_ring(), "https://localhost/")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    tenant.item("a", 1).await;
    let worker = pool("feed_worker").await;
    let real = Pusher::from_env(&Env::from_fn(env), worker, key_ring()).unwrap();
    real.run_once().await.unwrap();
    let status = tenant.status().await.webhook.unwrap();
    assert_eq!(status.last_error.as_deref(), Some("unreachable"));
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn tests_schedules_and_plans_are_checked() {
    let world = World::new().await;
    let tenant = world.tenant("free").await;
    let mut tx = tenant.begin().await;
    let refused = settings::set_webhook(&mut tx, &key_ring(), HOOK).await;
    assert!(matches!(refused, Err(PushError::Plan)));
    let refused = settings::set_email(&mut tx, Uuid::nil(), true).await;
    assert!(matches!(refused, Err(PushError::Plan)));
    let refused = settings::test(&mut tx, Channel::Ntfy).await;
    assert!(matches!(refused, Err(PushError::NotFound)));
    for (zone, hour) in [
        ("Europe/Nowhere", 8),
        ("XYZ-3", 8),
        ("", 8),
        ("UTC", 24),
        ("UTC", -1),
    ] {
        let refused = settings::set_schedule(&mut tx, zone, hour).await;
        assert!(matches!(refused, Err(PushError::Schedule)), "{zone} {hour}");
    }
    for (former, name) in settings::FORMER_ZONES {
        settings::set_schedule(&mut tx, former, 8).await.unwrap();
        let status = settings::push(&mut tx, Uuid::nil()).await.unwrap();
        assert_eq!(status.schedule.unwrap().time_zone, name);
    }
    settings::set_schedule(&mut tx, "Asia/Kolkata", 7)
        .await
        .unwrap();
    let schedule = settings::push(&mut tx, Uuid::nil())
        .await
        .unwrap()
        .schedule
        .unwrap();
    assert_eq!(
        (
            schedule.next_daily_at.hour(),
            schedule.next_daily_at.minute()
        ),
        (1, 30)
    );
    drop(tx);

    tenant.topic().await;
    let mut tx = tenant.begin().await;
    settings::test(&mut tx, Channel::Ntfy).await.unwrap();
    let again = settings::test(&mut tx, Channel::Ntfy).await;
    assert!(matches!(again, Err(PushError::TooSoon)));
    tx.commit().await.unwrap();
    assert_eq!(world.push().await[0].json()["title"], "Push works");

    // A new topic replaces the old one, and what is removed gets nothing.
    let topic = tenant.topic().await;
    let mut tx = tenant.begin().await;
    let again = settings::test(&mut tx, Channel::Ntfy).await;
    assert!(matches!(again, Err(PushError::TooSoon)), "{again:?}");
    drop(tx);
    tenant.item("a", 1).await;
    assert_eq!(world.push().await[0].json()["topic"], topic);
    tenant.item("b", 1).await;
    let mut tx = tenant.begin().await;
    settings::remove(&mut tx, Channel::Ntfy).await.unwrap();
    tx.commit().await.unwrap();
    tenant.wait("1 minute").await;
    assert!(world.push().await.is_empty());
}
