//! Drives the fetch pool against real Postgres and pgBouncer. Feeds are played
//! by a local server and the object store by memory. Run with
//! `scripts/test-db.sh`.
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::{
    collections::HashMap,
    fmt::Write,
    sync::{Arc, Mutex},
    time::Duration,
};

use feed_db::audit::Actor;
use feed_db::{TenantTx, keystore};
use feed_fetch::Fetcher;
use feed_ingest::{
    Ingest, IngestError, Queue, Store,
    inbox::{self, Filter, Item},
    subscriptions::{self, Changes, Subscription},
    webhook,
};
use feed_testing::{connect, key_ring, pool};
use sqlx::{AssertSqlSafe, PgPool};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{Mutex as AsyncMutex, MutexGuard, watch},
};
use uuid::Uuid;

/// Claiming works on the whole pool, so these tests take turns.
static TURN: AsyncMutex<()> = AsyncMutex::const_new(());

/// Without the samples that come with the schema.
const ITEMS: &str = "app.items WHERE title NOT LIKE 'Sample:%'";
const ENTRIES: &str = "app.feed_items WHERE feed_id <> '00000000-0000-4000-8000-000000000000'";

type Pages = Arc<Mutex<HashMap<String, String>>>;

struct World {
    web: PgPool,
    pages: Pages,
    requests: Arc<Mutex<Vec<String>>>,
    port: u16,
    store: Store,
    ingest: Arc<Ingest>,
    _turn: MutexGuard<'static, ()>,
}

/// Serves `pages` by `host/path`; a missing page is a 503. Page bodies double
/// as their own `ETag`.
async fn serve(listener: TcpListener, pages: Pages, requests: Arc<Mutex<Vec<String>>>) {
    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (pages, requests) = (pages.clone(), requests.clone());
        tokio::spawn(async move {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                if stream.read_buf(&mut request).await.unwrap_or(0) == 0 {
                    return;
                }
            }
            let request = String::from_utf8(request).unwrap();
            let line = |name: &str| {
                let found = request.lines().find_map(|line| line.strip_prefix(name));
                found.map(ToOwned::to_owned)
            };
            let path = request.split(' ').nth(1).unwrap();
            let page = format!("{}{path}", line("host: ").unwrap());
            requests.lock().unwrap().push(page.clone());
            let body = pages.lock().unwrap().get(&page).cloned();
            let reply = match body {
                None => "HTTP/1.1 503 Down\r\ncontent-length: 0\r\n\r\n".to_owned(),
                Some(body) => {
                    let etag = format!("\"{}\"", body.len());
                    if line("if-none-match: ").as_ref() == Some(&etag) {
                        "HTTP/1.1 304 Not Modified\r\n\r\n".to_owned()
                    } else {
                        format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/rss+xml\r\n\
                             etag: {etag}\r\ncontent-length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    }
                }
            };
            stream.write_all(reply.as_bytes()).await.unwrap();
        });
    }
}

/// An RSS document with one item per `(guid, link, body)`.
fn rss(items: &[(&str, &str, &str)]) -> String {
    let mut xml = "<rss version='2.0'><channel><title>A &amp; B</title>".to_owned();
    for (guid, link, body) in items {
        write!(
            xml,
            "<item><guid>{guid}</guid><link>{link}</link><title>Title of {link}</title>\
             <pubDate>Fri, 25 Dec 2026 11:04:05 GMT</pubDate>\
             <description><![CDATA[{body}]]></description></item>"
        )
        .unwrap();
    }
    xml + "</channel></rss>"
}

fn many(count: usize) -> String {
    let links: Vec<String> = (0..count)
        .map(|n| format!("https://many.test/{n}"))
        .collect();
    let items: Vec<_> = links
        .iter()
        .map(|link| (link.as_str(), link.as_str(), "x"))
        .collect();
    rss(&items)
}

impl World {
    async fn new() -> Self {
        let turn = TURN.lock().await;
        let mut db = connect("postgres").await;
        for sql in [
            "DELETE FROM app.feeds WHERE url <> 'sample:'",
            "DELETE FROM app.items WHERE title NOT LIKE 'Sample:%'",
            "DELETE FROM app.item_usage",
            "DELETE FROM app.loose_items",
            "DELETE FROM app.object_trash",
            "DELETE FROM pgmq.q_fanout",
            "DELETE FROM pgmq.q_webhook",
        ] {
            sqlx::query(sql).execute(&mut db).await.unwrap();
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (pages, requests) = (Pages::default(), Arc::default());
        tokio::spawn(serve(listener, pages.clone(), Arc::clone(&requests)));
        let store = Store::in_memory();
        Self {
            web: pool("feed_web").await,
            pages,
            requests,
            port,
            ingest: Arc::new(worker(port, &store).await),
            store,
            _turn: turn,
        }
    }

    fn publish(&self, page: &str, body: String) {
        self.pages.lock().unwrap().insert(page.to_owned(), body);
    }

    fn unpublish(&self, page: &str) {
        self.pages.lock().unwrap().remove(page);
    }

    fn requests(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    async fn tenant(&self) -> Tenant {
        let id = Uuid::new_v4();
        let mut tx = TenantTx::begin(&self.web, id).await.unwrap();
        sqlx::query("INSERT INTO app.tenants (id, slug, name) VALUES ($1, 't-' || $1::uuid, 'x')")
            .bind(id)
            .execute(&mut *tx)
            .await
            .unwrap();
        keystore::create(&mut tx, &key_ring()).await.unwrap();
        tx.commit().await.unwrap();
        Tenant {
            id,
            web: self.web.clone(),
        }
    }

    async fn tenant_on(&self, plan: &str) -> Tenant {
        let tenant = self.tenant().await;
        tenant.change("plan", plan).await;
        tenant
    }

    /// Makes every feed due and polls until none is.
    async fn poll_all(&self) {
        execute("UPDATE app.feeds SET next_fetch_at = now()").await;
        self.poll_due().await;
    }

    async fn poll_due(&self) {
        loop {
            let claims = self.ingest.claim(16).await.unwrap();
            if claims.is_empty() {
                break;
            }
            for claim in claims {
                self.ingest.poll(claim).await;
            }
        }
    }
}

/// What a sender puts in the signature header.
fn sign(key: &str, body: &str) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key.as_bytes()).unwrap();
    mac.update(body.as_bytes());
    let tag = mac.finalize().into_bytes();
    format!("sha256={}", data_encoding::HEXLOWER.encode(&tag))
}

/// Runs until nothing is left to delete, an hour after everything that happened.
async fn collect(world: &World) {
    let worker = pool("feed_worker").await;
    loop {
        execute("UPDATE app.object_trash SET at = at - interval '2 hours'").await;
        let rows: i32 = sqlx::query_scalar("SELECT app.collect_garbage(2)")
            .fetch_one(&worker)
            .await
            .unwrap();
        let more = world.ingest.delete_objects().await.unwrap();
        if rows == 0 && !more && count("app.object_trash").await == 0 {
            break;
        }
    }
}

async fn worker(port: u16, store: &Store) -> Ingest {
    let fetcher = Fetcher::for_tests(move |name| {
        let known = name
            .strip_suffix(".test")
            .is_some_and(|name| name != "unknown");
        known.then(|| ([127, 0, 0, 1], port).into())
    });
    let pool = pool("feed_worker").await;
    Ingest::new(pool, key_ring(), fetcher, store.clone(), None).with_fanout_page(2)
}

async fn execute(sql: &'static str) {
    sqlx::query(sql)
        .execute(&mut connect("postgres").await)
        .await
        .unwrap();
}

async fn count(sql: &str) -> i64 {
    sqlx::query_scalar(AssertSqlSafe(format!("SELECT count(*) FROM {sql}")))
        .fetch_one(&mut connect("postgres").await)
        .await
        .unwrap()
}

struct Tenant {
    id: Uuid,
    web: PgPool,
}

impl Tenant {
    async fn begin(&self) -> TenantTx {
        TenantTx::begin(&self.web, self.id).await.unwrap()
    }

    /// Sets the plan or the status.
    async fn change(&self, column: &str, value: &str) {
        let sql = format!("UPDATE app.tenants SET {column} = '{value}' WHERE id = $1");
        sqlx::query(AssertSqlSafe(sql))
            .bind(self.id)
            .execute(&mut connect("postgres").await)
            .await
            .unwrap();
    }

    async fn left_out(&self) -> i64 {
        sqlx::query_scalar(
            "SELECT coalesce(sum(left_out), 0) FROM app.item_usage WHERE tenant_id = $1",
        )
        .bind(self.id)
        .fetch_one(&mut connect("postgres").await)
        .await
        .unwrap()
    }

    async fn subscribe(&self, url: &str) -> Uuid {
        let mut tx = self.begin().await;
        let feed = subscriptions::add(&mut tx, url, false).await.unwrap();
        tx.commit().await.unwrap();
        feed
    }

    async fn inbox(&self) -> Vec<Item> {
        inbox::list(&mut self.begin().await, Filter::default())
            .await
            .unwrap()
    }

    async fn delivered(&self) -> i64 {
        count(&format!("app.tenant_items WHERE tenant_id = '{}'", self.id)).await
    }

    async fn feed(&self) -> Subscription {
        let mut feeds = subscriptions::list(&mut self.begin().await).await.unwrap();
        assert_eq!(feeds.len(), 1);
        feeds.remove(0)
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_feed_is_fetched_once_for_all_its_subscribers() {
    let world = World::new().await;
    let raw = "<p>Hello <b>there</b></p><script>evil()</script>";
    world.publish("blog.test/feed", rss(&[("1", "/post", raw)]));
    let (a, b, stranger) = (
        world.tenant().await,
        world.tenant().await,
        world.tenant().await,
    );
    let feed = a.subscribe("http://blog.test/feed").await;
    assert_eq!(b.subscribe("HTTP://BLOG.test:80/feed#top").await, feed);
    assert_eq!(a.feed().await.health, "pending");
    world.poll_due().await;

    assert_eq!(world.requests(), 1);
    for tenant in [&a, &b] {
        let inbox = tenant.inbox().await;
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].url.as_deref(), Some("http://blog.test/post"));
        assert_eq!(inbox[0].title, "Title of /post");
        assert_eq!(inbox[0].excerpt, "Hello there");
        assert_eq!(inbox[0].feed_id, feed);
        let shown = tenant.feed().await;
        assert_eq!(shown.health, "healthy");
        assert_eq!(shown.title.as_deref(), Some("A & B"));
    }
    assert!(stranger.inbox().await.is_empty());

    // The original is kept byte for byte, and so is the whole response.
    let (raw_key, warc_key): (String, String) = sqlx::query_as(
        "SELECT i.body_raw_key, f.warc_key FROM app.items i JOIN app.feed_items f ON item_id = i.id
         WHERE i.body_raw_key IS NOT NULL",
    )
    .fetch_one(&mut connect("postgres").await)
    .await
    .unwrap();
    assert_eq!(world.store.get(&raw_key).await.unwrap(), raw);
    assert!(raw_key.ends_with(blake3::hash(raw.as_bytes()).to_hex().as_str()));
    let warc = world.store.get(&warc_key).await.unwrap();
    let mut text = String::new();
    std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(&warc[..]), &mut text).unwrap();
    assert!(
        text.starts_with("WARC/1.1\r\nWARC-Type: response\r\n"),
        "{text}"
    );
    assert!(text.contains("\r\nWARC-Target-URI: http://blog.test/feed\r\n"));
    assert!(text.contains(&rss(&[("1", "/post", raw)])));
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn only_new_entries_are_delivered() {
    let world = World::new().await;
    world.publish("blog.test/feed", rss(&[("1", "/1", "a")]));
    let tenant = world.tenant().await;
    tenant.subscribe("http://blog.test/feed").await;
    world.poll_due().await;
    let stored = "app.feeds WHERE etag IS NOT NULL AND body_hash IS NOT NULL";
    assert_eq!(count(stored).await, 1);
    world.poll_all().await;
    assert_eq!((world.requests(), tenant.delivered().await), (2, 1));

    world.publish("blog.test/feed", rss(&[("2", "/2", "b"), ("1", "/1", "a")]));
    world.poll_all().await;
    assert_eq!(tenant.delivered().await, 2);
    // Not due again until the interval has passed.
    world.poll_due().await;
    assert_eq!(world.requests(), 3);
    let in_time = "app.feeds WHERE next_fetch_at BETWEEN now() + interval '26 minutes'
                   AND now() + interval '34 minutes'";
    assert_eq!(count(in_time).await, 1);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_late_subscriber_gets_recent_items_at_once() {
    let world = World::new().await;
    world.publish("blog.test/feed", rss(&[("1", "/1", "a"), ("2", "/2", "b")]));
    world
        .tenant()
        .await
        .subscribe("http://blog.test/feed")
        .await;
    world.poll_due().await;
    let late = world.tenant().await;
    late.subscribe("http://blog.test/feed").await;
    assert_eq!((world.requests(), late.inbox().await.len()), (1, 2));
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn many_can_subscribe_to_one_feed_at_the_same_moment() {
    let world = World::new().await;
    for round in 0..10 {
        let url = format!("http://blog.test/{round}");
        world.publish(&url[7..], rss(&[("1", &url, "a")]));
        let mut tenants = Vec::new();
        for _ in 0..4 {
            tenants.push(world.tenant().await);
        }
        world.tenant().await.subscribe(&url).await;
        let [a, b, c, d] = &tenants[..] else {
            unreachable!()
        };
        // While the feed is being polled, too.
        let poll = world.poll_due();
        tokio::join!(
            a.subscribe(&url),
            b.subscribe(&url),
            c.subscribe(&url),
            d.subscribe(&url),
            poll
        );
        while world.ingest.run_fanout_once().await.unwrap() {}
        for tenant in &tenants {
            assert_eq!(tenant.delivered().await, 1, "round {round}");
        }
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn health_follows_failures_and_recovery() {
    let world = World::new().await;
    let tenant = world.tenant().await;
    let id = tenant.subscribe("http://blog.test/feed").await;
    world.poll_due().await;
    let feed = tenant.feed().await;
    assert_eq!(feed.health, "degraded");
    assert_eq!(feed.last_error.as_deref(), Some("http_503"));

    execute("UPDATE app.feeds SET created_at = now() - interval '179 minutes'").await;
    assert_eq!(tenant.feed().await.health, "degraded");
    execute("UPDATE app.feeds SET created_at = now() - interval '181 minutes'").await;
    assert_eq!(tenant.feed().await.health, "down");
    // Six intervals are longer for a feed that is polled less often.
    let mut tx = tenant.begin().await;
    subscriptions::update(
        &mut tx,
        id,
        Changes {
            poll_minutes: Some(60),
            ..Changes::default()
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(tenant.feed().await.health, "degraded");

    world.poll_all().await;
    let backed_off =
        "app.feeds WHERE fail_count = 2 AND next_fetch_at > now() + interval '100 minutes'";
    assert_eq!(count(backed_off).await, 1);
    world.publish("blog.test/feed", rss(&[("1", "/1", "a")]));
    world.poll_all().await;
    let feed = tenant.feed().await;
    assert_eq!((feed.health.as_str(), feed.last_error), ("healthy", None));
    assert_eq!(tenant.delivered().await, 1);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn at_most_two_polls_per_host_across_workers() {
    let world = World::new().await;
    let tenant = world.tenant_on("pro").await;
    for n in 0..5 {
        tenant.subscribe(&format!("http://busy.test/{n}")).await;
    }
    tenant.subscribe("http://calm.test/").await;
    let other = worker(world.port, &world.store).await;
    let (first, second) = tokio::join!(world.ingest.claim(16), other.claim(16));
    let (first, second) = (first.unwrap(), second.unwrap());
    assert_eq!(first.len() + second.len(), 3);
    assert_eq!(
        count("app.feeds WHERE host = 'busy.test' AND lease IS NOT NULL").await,
        2
    );
    // Each finished poll makes room for one more.
    let (ingest, claim) = if first.is_empty() {
        (&other, second)
    } else {
        (&*world.ingest, first)
    };
    for claim in claim {
        ingest.poll(claim).await;
    }
    assert_eq!(ingest.claim(16).await.unwrap().len(), 2);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn feeds_nobody_wants_are_not_polled() {
    let world = World::new().await;
    let tenant = world.tenant().await;
    let paused = tenant.subscribe("http://paused.test/").await;
    let removed = tenant.subscribe("http://removed.test/").await;
    let mut tx = tenant.begin().await;
    subscriptions::update(
        &mut tx,
        paused,
        Changes {
            enabled: Some(false),
            ..Changes::default()
        },
    )
    .await
    .unwrap();
    subscriptions::remove(&mut tx, removed).await.unwrap();
    tx.commit().await.unwrap();
    world.poll_all().await;
    assert_eq!(world.requests(), 0);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_poll_that_lost_its_lease_saves_nothing() {
    let world = World::new().await;
    world.publish("blog.test/feed", rss(&[("1", "/1", "a")]));
    let tenant = world.tenant().await;
    tenant.subscribe("http://blog.test/feed").await;
    let slow = world.ingest.claim(16).await.unwrap().remove(0);
    execute("UPDATE app.feeds SET leased_until = now() - interval '1 second'").await;
    let other = worker(world.port, &world.store).await;
    let fast = other.claim(16).await.unwrap().remove(0);
    world.ingest.poll(slow).await;
    assert_eq!(tenant.delivered().await, 0);
    assert_eq!(count(ENTRIES).await + count(ITEMS).await, 0);
    other.poll(fast).await;
    assert_eq!(tenant.delivered().await, 1);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn nobody_can_plant_content_under_anothers_link() {
    let world = World::new().await;
    let link = "https://vendor.test/advisory";
    let mut forged = rss(&[("x", link, "Nothing to see here")]);
    forged = forged.replace("Title of", "Harmless:");
    world.publish("attacker.test/", forged);
    world.publish(
        "vendor.test/",
        rss(&[("1", link, "Critical flaw, patch now")]),
    );
    world.publish(
        "mirror.test/",
        rss(&[("9", link, "Critical flaw, patch now")]),
    );
    let (attacker, victim) = (world.tenant().await, world.tenant().await);
    attacker.subscribe("http://attacker.test/").await;
    world.poll_due().await;
    victim.subscribe("http://vendor.test/").await;
    world.poll_due().await;
    let inbox = victim.inbox().await;
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].excerpt, "Critical flaw, patch now");
    assert_eq!(inbox[0].duplicate_of, None);

    // An exact copy, on the other hand, is stored only once.
    let reader = world.tenant().await;
    reader.subscribe("http://mirror.test/").await;
    world.poll_due().await;
    assert_eq!(reader.inbox().await[0].id, inbox[0].id);
    assert_eq!(count(ITEMS).await, 2);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn copies_from_a_tenants_other_feeds_are_marked() {
    let world = World::new().await;
    let article = "A flaw was found in the way the kernel handles page table entries \
        when a process unmaps a region while another thread is faulting it in. A local user with \
        no special privileges could use this flaw to read memory of other processes, or possibly \
        to raise their privileges on the system. The issue is tracked as CVE-2026-1234 and is \
        fixed in version 6.18. Users should update as soon as packages are available for them.";
    let sibling = article.replace("1234", "1243");
    world.publish("one.test/", rss(&[("1", "https://one.test/a", article)]));
    world.publish(
        "two.test/",
        rss(&[
            (
                "same-link",
                "https://one.test/a?utm_source=two",
                "A short pointer",
            ),
            (
                "same-text",
                "https://two.test/copy",
                &format!("<p>{article}</p>"),
            ),
            ("other-cve", "https://two.test/other", &sibling),
            (
                "in-one-feed",
                "https://two.test/copy#2",
                &format!("<i>{article}</i>"),
            ),
        ]),
    );
    let (both, only_two) = (world.tenant().await, world.tenant().await);
    both.subscribe("http://one.test/").await;
    world.poll_due().await;
    let original = both.inbox().await[0].id;
    both.subscribe("http://two.test/").await;
    only_two.subscribe("http://two.test/").await;
    world.poll_due().await;

    let marked: HashMap<String, Option<Uuid>> = both
        .inbox()
        .await
        .into_iter()
        .map(|item| (item.url.unwrap(), item.duplicate_of))
        .collect();
    assert_eq!(marked["https://one.test/a"], None);
    assert_eq!(marked["https://one.test/a?utm_source=two"], Some(original));
    assert_eq!(marked["https://two.test/copy"], Some(original));
    assert_eq!(marked["https://two.test/copy#2"], Some(original));
    assert_eq!(marked["https://two.test/other"], None);
    // A copy of a copy that does not resemble the original is not marked: marks
    // lead to an original, never on to another copy.
    world.publish(
        "three.test/",
        rss(&[("1", "https://two.test/copy", "A correction")]),
    );
    both.subscribe("http://three.test/").await;
    world.poll_due().await;
    let inbox = both.inbox().await;
    let correction = inbox
        .iter()
        .find(|item| item.excerpt == "A correction")
        .unwrap();
    assert_eq!(correction.duplicate_of, None);

    // For whoever does not have the original, nothing is a copy.
    let inbox = only_two.inbox().await;
    assert_eq!(inbox.len(), 4);
    assert!(inbox.iter().all(|item| item.duplicate_of.is_none()));
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn every_subscriber_is_reached_through_the_queue() {
    let world = World::new().await;
    world.publish("blog.test/feed", rss(&[("1", "/1", "a"), ("2", "/2", "b")]));
    let mut tenants = Vec::new();
    for _ in 0..5 {
        let tenant = world.tenant().await;
        tenant.subscribe("http://blog.test/feed").await;
        tenants.push(tenant);
    }
    world.poll_due().await;
    assert_eq!(count("app.tenant_items").await, 2 * 2); // one page, see worker()
    let mut runs = 0;
    while world.ingest.run_fanout_once().await.unwrap() {
        runs += 1;
    }
    assert_eq!(runs, 2);
    for tenant in tenants {
        assert_eq!(tenant.delivered().await, 2);
    }
    assert_eq!(count("pgmq.q_fanout").await, 0);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_first_poll_keeps_the_newest_and_later_bursts_lose_nothing() {
    let world = World::new().await;
    world.publish("many.test/", many(120));
    let tenant = world.tenant_on("team").await;
    tenant.subscribe("http://many.test/").await;
    world.poll_due().await;
    assert_eq!(tenant.delivered().await, 50);
    assert_eq!(count(ENTRIES).await, 120);

    // More than one batch, which takes several polls a minute apart.
    world.publish("many.test/", many(120 + 2500));
    for done in [1000, 2000, 2500] {
        world.poll_all().await;
        assert_eq!(tenant.delivered().await, 50 + done);
        let soon =
            "app.feeds WHERE host = 'many.test' AND next_fetch_at < now() + interval '61 seconds'";
        assert_eq!(count(soon).await, i64::from(done < 2500));
    }
    world.poll_all().await;
    assert_eq!(world.requests(), 1 + 4);
    assert_eq!(tenant.delivered().await, 50 + 2500);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_document_of_countless_tiny_entries_is_refused() {
    let world = World::new().await;
    let entries = "<item><guid>1</guid></item>".repeat(100_000);
    let document = format!("<rss version='2.0'><channel>{entries}</channel></rss>");
    world.publish("tiny.test/", document);
    let tenant = world.tenant().await;
    tenant.subscribe("http://tiny.test/").await;
    world.poll_due().await;
    let feed = tenant.feed().await;
    assert_eq!(
        (feed.health.as_str(), feed.last_error.as_deref()),
        ("degraded", Some("too_large"))
    );
    assert_eq!(count(ENTRIES).await, 0);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn pushed_documents_need_a_signature_and_are_sealed_in_the_queue() {
    let world = World::new().await;
    let (tenant, other) = (world.tenant().await, world.tenant().await);
    let mut tx = tenant.begin().await;
    let (feed, secret) = subscriptions::add_webhook(&mut tx, &key_ring(), "CI")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let body = rss(&[("1", "https://ci.test/1", "pushed-content")]);
    let good = sign(secret.as_str(), &body);
    let push = async |feed, signature: &str, body: &str| {
        webhook::accept(&world.web, &key_ring(), feed, signature, body.as_bytes())
            .await
            .unwrap()
    };
    assert!(!push(feed, "", &body).await);
    assert!(!push(feed, &sign("wrong", &body), &body).await);
    assert!(!push(feed, &good, "tampered").await);
    assert!(!push(Uuid::new_v4(), &good, &body).await);
    assert_eq!(count("pgmq.q_webhook").await, 0);

    assert!(push(feed, &good, &body).await);
    let plain = "pgmq.q_webhook WHERE message::text LIKE '%pushed%'
                 OR position('pushed'::bytea IN decode(message->>'sealed', 'base64')) > 0";
    assert_eq!((count("pgmq.q_webhook").await, count(plain).await), (1, 0));
    let secret_text = format!(
        "app.webhooks WHERE position('{}'::bytea IN secret) > 0",
        secret.as_str()
    );
    assert_eq!(
        (count("app.webhooks").await > 0, count(&secret_text).await),
        (true, 0)
    );

    assert!(world.ingest.run_webhook_once().await.unwrap());
    assert!(!world.ingest.run_webhook_once().await.unwrap());
    assert_eq!(tenant.inbox().await[0].excerpt, "pushed-content");
    assert!(other.inbox().await.is_empty());

    // A document that is not a feed is reported, and does not block the queue.
    assert!(push(feed, &sign(secret.as_str(), "junk"), "junk").await);
    assert!(world.ingest.run_webhook_once().await.unwrap());
    assert_eq!(count("pgmq.q_webhook").await, 0);
    let shown = tenant.feed().await;
    assert_eq!(shown.last_error.as_deref(), Some("not_a_feed"));
    assert_eq!(shown.health, "degraded");

    let mut tx = tenant.begin().await;
    subscriptions::remove(&mut tx, feed).await.unwrap();
    tx.commit().await.unwrap();
    assert!(!push(feed, &good, &body).await);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn the_days_limit_holds_for_each_tenant_and_says_what_is_missing() {
    let world = World::new().await;
    world.publish("many.test/", many(80));
    let (free, team) = (world.tenant().await, world.tenant_on("team").await);
    for tenant in [&free, &team] {
        tenant.subscribe("http://many.test/").await;
    }
    world.poll_due().await;
    // The first 50 are on top of the limit.
    world.publish("many.test/", many(80 + 45));
    world.poll_all().await;
    assert_eq!((free.delivered().await, free.left_out().await), (95, 0));
    world.publish("many.test/", many(125 + 20));
    world.poll_all().await;
    assert_eq!((free.delivered().await, free.left_out().await), (100, 15));
    world.publish("many.test/", many(145 + 7));
    world.poll_all().await;
    assert_eq!((free.delivered().await, free.left_out().await), (100, 22));
    assert_eq!(
        (team.delivered().await, team.left_out().await),
        (50 + 72, 0)
    );

    // Trying out another source is still possible.
    world.publish("blog.test/feed", rss(&[("1", "/1", "a"), ("2", "/2", "b")]));
    let feed = free.subscribe("http://blog.test/feed").await;
    world.poll_due().await;
    assert_eq!((free.delivered().await, free.left_out().await), (102, 22));
    // What a tenant has already is not left out.
    let ids: Vec<Uuid> = free.inbox().await.iter().map(|item| item.id).collect();
    sqlx::query("SELECT app.deliver($1, $2, '00000000-0000-0000-0000-000000000000', 10)")
        .bind(feed)
        .bind(&ids)
        .execute(&pool("feed_worker").await)
        .await
        .unwrap();
    assert_eq!((free.delivered().await, free.left_out().await), (102, 22));

    execute("UPDATE app.item_usage SET day = day - 1").await;
    world.publish("many.test/", many(152 + 8));
    world.poll_all().await;
    assert_eq!((free.delivered().await, free.left_out().await), (110, 22));
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn nothing_arrives_from_suspended_sources() {
    let world = World::new().await;
    world.publish("blog.test/feed", rss(&[("1", "/1", "a")]));
    let (late, paying) = (world.tenant_on("pro").await, world.tenant().await);
    late.subscribe("http://blog.test/feed").await;
    let mut tx = late.begin().await;
    let (hook, secret) = subscriptions::add_webhook(&mut tx, &key_ring(), "CI")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    late.change("status", "read_only").await;
    world.poll_due().await;
    assert_eq!(late.delivered().await, 1);

    late.change("status", "paused").await;
    world.publish("blog.test/feed", rss(&[("1", "/1", "a"), ("2", "/2", "b")]));
    let before = world.requests();
    world.poll_all().await;
    assert_eq!(world.requests(), before, "nobody is waiting for this feed");
    paying.subscribe("http://blog.test/feed").await;
    world.poll_all().await;
    assert_eq!((late.delivered().await, paying.delivered().await), (1, 2));

    let body = rss(&[("1", "https://ci.test/1", "x")]);
    let tag = sign(secret.as_str(), &body);
    let push = async || webhook::accept(&world.web, &key_ring(), hook, &tag, body.as_bytes()).await;
    assert!(matches!(push().await, Err(IngestError::Suspended)));
    late.change("status", "active").await;
    assert!(push().await.unwrap());
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn items_leave_the_inbox_when_the_plan_no_longer_keeps_them() {
    let world = World::new().await;
    world.publish("many.test/", many(30));
    let (free, pro) = (world.tenant().await, world.tenant_on("pro").await);
    for tenant in [&free, &pro] {
        tenant.subscribe("http://many.test/").await;
    }
    world.poll_due().await;
    let worker = pool("feed_worker").await;
    let expire = async |most: i32| -> i32 {
        sqlx::query_scalar("SELECT app.expire_items($1)")
            .bind(most)
            .fetch_one(&worker)
            .await
            .unwrap()
    };
    execute("UPDATE app.tenant_items SET delivered_at = now() - interval '29 days'").await;
    assert_eq!(expire(100).await, 0);
    execute("UPDATE app.tenant_items SET delivered_at = now() - interval '31 days'").await;
    assert_eq!(
        (expire(20).await, expire(20).await, expire(20).await),
        (20, 10, 0)
    );
    assert_eq!((free.delivered().await, pro.delivered().await), (0, 30));
    assert_eq!(count(ITEMS).await, 30, "the pool is for everybody");

    // Whoever changes to a smaller plan has time to think again.
    pro.change("plan", "free").await;
    assert_eq!(expire(100).await, 0);
    execute("UPDATE app.tenants SET items_kept_until = now() - interval '1 second' WHERE items_kept_until IS NOT NULL").await;
    assert_eq!(expire(100).await, 30);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn the_loops_do_all_this_unattended_and_stop_when_told() {
    let world = World::new().await;
    world.publish("blog.test/feed", rss(&[("1", "/1", "a")]));
    let (stop, stopping) = watch::channel(false);
    let polls = tokio::spawn(world.ingest.clone().run_polls(stopping.clone()));
    let queue = tokio::spawn(world.ingest.clone().run_queue(Queue::Fanout, stopping));
    let mut tenants = Vec::new();
    for _ in 0..3 {
        let tenant = world.tenant().await;
        tenant.subscribe("http://blog.test/feed").await;
        tenants.push(tenant);
    }
    for tenant in &tenants {
        for attempt in 0.. {
            if tenant.delivered().await == 1 {
                break;
            }
            assert!(attempt < 100, "nothing was delivered");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    world.unpublish("blog.test/feed");
    stop.send_replace(true);
    for task in [polls, queue] {
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }
    assert_eq!(count("app.feeds WHERE lease IS NOT NULL").await, 0);
}

/// Calls a function that only an operator may use.
async fn operate(sql: &'static str, id: Uuid) -> bool {
    sqlx::query_scalar(sql)
        .bind(id)
        .fetch_one(&mut connect("feed_superadmin").await)
        .await
        .unwrap()
}

/// The names of all objects that rows point to.
async fn named_objects() -> Vec<String> {
    sqlx::query_scalar(
        "SELECT body_raw_key FROM app.items WHERE body_raw_key IS NOT NULL
         UNION SELECT warc_key FROM app.feed_items WHERE warc_key IS NOT NULL",
    )
    .fetch_all(&mut connect("postgres").await)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn what_a_feed_brought_goes_with_it_when_it_is_taken_down() {
    let world = World::new().await;
    world.publish(
        "bad.test/feed",
        rss(&[
            ("1", "/a", "bad <b>a</b>"),
            ("2", "/b", "bad b"),
            ("3", "/c", "bad c"),
        ]),
    );
    world.publish(
        "good.test/feed",
        rss(&[("1", "http://good.test/1", "good <b>one</b>")]),
    );
    let (a, b) = (world.tenant().await, world.tenant().await);
    let bad = a.subscribe("http://bad.test/feed").await;
    b.subscribe("http://bad.test/feed").await;
    b.subscribe("http://good.test/feed").await;
    world.poll_due().await;
    assert_eq!((a.delivered().await, b.delivered().await), (3, 4));
    let before = named_objects().await;

    assert!(operate("SELECT app.take_down($1, 'unlawful')", bad).await);
    assert!(!operate("SELECT app.take_down($1, 'again')", bad).await);
    collect(&world).await;
    assert_eq!((a.delivered().await, b.delivered().await), (0, 1));
    assert_eq!((count(ITEMS).await, count(ENTRIES).await), (1, 1));
    assert_eq!(a.feed().await.health, "taken_down");
    let after = named_objects().await;
    assert_eq!((before.len(), after.len()), (6, 2));
    for key in &before {
        assert_eq!(
            world.store.get(key).await.is_ok(),
            after.contains(key),
            "{key}"
        );
    }

    // It is fetched no more, and nobody gets it back by adding it again.
    let requests = world.requests();
    execute("UPDATE app.feeds SET next_fetch_at = now() WHERE taken_down_at IS NULL").await;
    world.poll_due().await;
    assert_eq!(world.requests(), requests + 1);
    let c = world.tenant().await;
    let mut tx = c.begin().await;
    let refused = subscriptions::add(&mut tx, "http://bad.test/feed", false).await;
    assert!(matches!(
        refused,
        Err(subscriptions::SubscriptionError::TakenDown)
    ));
    drop(tx);
    let wanted =
        ["http://bad.test/feed", "http://good.test/feed"].map(|url| subscriptions::Wanted {
            source: feed_ingest::adapter::Source::parse(url).unwrap(),
            title: None,
            poll_minutes: None,
        });
    let added = subscriptions::add_all(&c.web, c.id, &wanted, Actor::default(), &["x"])
        .await
        .unwrap();
    assert_eq!((added.added, added.refused), (1, 1));

    // Restored, it starts over, even though the document is the same.
    assert!(operate("SELECT app.restore_feed($1)", bad).await);
    world.poll_due().await;
    assert_eq!((a.delivered().await, b.delivered().await), (3, 4));
    for key in named_objects().await {
        assert!(world.store.get(&key).await.is_ok(), "{key}");
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_deleted_tenant_leaves_nothing_but_what_others_have() {
    let world = World::new().await;
    world.publish("shared.test/feed", rss(&[("1", "/a", "shared <b>a</b>")]));
    world.publish("own.test/feed", rss(&[("1", "/b", "own <b>b</b>")]));
    let (gone, stays) = (world.tenant().await, world.tenant().await);
    gone.subscribe("http://shared.test/feed").await;
    gone.subscribe("http://own.test/feed").await;
    stays.subscribe("http://shared.test/feed").await;
    world.poll_due().await;
    let mut tx = gone.begin().await;
    let (hook, secret) = subscriptions::add_webhook(&mut tx, &key_ring(), "Mine")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let body = rss(&[("1", "http://secret.test/1", "a <b>secret</b>")]);
    let signed = sign(secret.as_str(), &body);
    let accept =
        async || webhook::accept(&world.web, &key_ring(), hook, &signed, body.as_bytes()).await;
    assert!(accept().await.unwrap());
    assert!(world.ingest.run_webhook_once().await.unwrap());
    // And one that is still on its way.
    assert!(accept().await.unwrap());
    let before = named_objects().await;
    assert_eq!((count(ITEMS).await, before.len()), (3, 5));

    assert!(operate("SELECT app.delete_tenant($1, NULL)", gone.id).await);
    assert!(!accept().await.unwrap());
    assert!(
        world.ingest.run_webhook_once().await.unwrap(),
        "dropped, as nothing can open it"
    );
    // A feed that nobody has stays for a day, in case somebody adds it again.
    execute("UPDATE app.feeds SET created_at = now() - interval '2 days' WHERE url <> 'sample:'")
        .await;
    collect(&world).await;
    sqlx::query("SELECT app.purge_expired()")
        .execute(&pool("feed_worker").await)
        .await
        .unwrap();
    collect(&world).await;

    assert_eq!(
        count(&format!("app.tenants WHERE id = '{}'", gone.id)).await,
        0
    );
    assert_eq!((stays.delivered().await, count(ITEMS).await), (1, 1));
    assert_eq!(count("app.feeds WHERE url <> 'sample:'").await, 1);
    let after = named_objects().await;
    assert_eq!(after.len(), 2);
    for key in &before {
        assert_eq!(
            world.store.get(key).await.is_ok(),
            after.contains(key),
            "{key}"
        );
    }
    assert_eq!(count("app.items WHERE title LIKE 'Sample:%'").await, 4);
}

/// Nothing that one sender pushes may hold up what others do.
#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_document_that_cannot_be_saved_does_not_block_the_queue() {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const SPELLED_OUT: &[u8] = b"!$(),/:;?@[\\]^`{|}~";
    let world = World::new().await;
    let (sender, other) = (world.tenant().await, world.tenant().await);
    // Short enough as a link, but far longer once it is spelled out.
    // And it must not be one that the index can compress.
    let mut long = "https://a.test/?q=".to_owned();
    while long.len() < 1950 {
        let random = Uuid::new_v4().into_bytes();
        for (letter, other) in random[..6].iter().zip(&random[10..]) {
            long.push(char::from(LETTERS[usize::from(*letter) % LETTERS.len()]));
            long.push(char::from(
                SPELLED_OUT[usize::from(*other) % SPELLED_OUT.len()],
            ));
        }
    }
    for (tenant, link) in [(&sender, long.as_str()), (&other, "https://b.test/1")] {
        let mut tx = tenant.begin().await;
        let (feed, key) = subscriptions::add_webhook(&mut tx, &key_ring(), "Scanner")
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let body = rss(&[("1", link, "text")]);
        let signature = sign(key.as_str(), &body);
        let accepted =
            webhook::accept(&world.web, &key_ring(), feed, &signature, body.as_bytes()).await;
        assert!(accepted.unwrap());
    }
    while world.ingest.run_webhook_once().await.unwrap() {}
    assert_eq!(count("pgmq.q_webhook").await, 0);
    assert_eq!(other.inbox().await.len(), 1);
    assert_eq!(sender.inbox().await.len(), 1);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn the_pool_takes_only_so_much_from_one_feed_in_a_day() {
    let world = World::new().await;
    let tenant = world.tenant_on("team").await;
    world.publish("many.test/", many(1));
    tenant.subscribe("http://many.test/").await;
    world.poll_due().await;
    world.publish("many.test/", many(5000));
    // Batches of a thousand: the limit is reached with the fifth, and with it the
    // polls every minute end.
    for _ in 0..5 {
        world.poll_all().await;
    }
    assert_eq!(count(ENTRIES).await, 5000);
    world.publish("many.test/", many(4999) + "<!-- changed -->");
    world.publish("more.test/", many(1));
    world.poll_all().await;
    let refused = "app.feeds WHERE last_error = 'too_many_items'
                   AND next_fetch_at > now() + interval '20 minutes'";
    assert_eq!(count(refused).await, 1);
    // A new day.
    execute("UPDATE app.feeds SET counted_on = counted_on - 1").await;
    world.poll_all().await;
    assert_eq!(count(refused).await, 0);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn one_tenant_cannot_fill_the_queue_for_pushed_documents() {
    let world = World::new().await;
    let (eager, other) = (world.tenant().await, world.tenant().await);
    let mut accepted = Vec::new();
    for (tenant, times) in [(&eager, 51), (&other, 1)] {
        let mut tx = tenant.begin().await;
        let added = subscriptions::add_webhook(&mut tx, &key_ring(), "Scanner").await;
        let (feed, key) = added.unwrap();
        tx.commit().await.unwrap();
        let body = rss(&[("1", "https://a.test/1", "text")]);
        let signature = sign(key.as_str(), &body);
        for _ in 0..times {
            let pushed =
                webhook::accept(&world.web, &key_ring(), feed, &signature, body.as_bytes()).await;
            accepted.push(pushed);
        }
    }
    let (last, others) = (accepted.remove(50), accepted);
    assert!(matches!(last, Err(IngestError::Backlog)), "{last:?}");
    assert!(others.into_iter().all(|pushed| matches!(pushed, Ok(true))));
}

/// Somebody whose feed a tenant also reads could otherwise make news disappear
/// that they know will come.
#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn nothing_urgent_stays_hidden_behind_a_decoy() {
    let world = World::new().await;
    let link = "https://vendor.test/advisory/1";
    world.publish("decoy.test/", rss(&[("1", link, "nothing to see")]));
    world.publish("vendor.test/", rss(&[("1", link, "remote code execution")]));
    let tenant = world.tenant().await;
    for feed in ["http://decoy.test/", "http://vendor.test/"] {
        tenant.subscribe(feed).await;
        world.poll_due().await;
    }
    let inbox = tenant.inbox().await;
    let (decoy, real) = match &inbox[..] {
        [one, two] if one.duplicate_of.is_some() => (two.id, one.id),
        [one, two] => (one.id, two.id),
        other => panic!("{other:?}"),
    };
    let mut db = connect("postgres").await;
    for order in [[(decoy, 3_i16), (real, 1)], [(real, 1), (decoy, 3)]] {
        sqlx::query(
            "UPDATE app.tenant_items SET state = 'waiting', priority = NULL,
                    duplicate_of = CASE item_id WHEN $1 THEN $2 END
             WHERE item_id IN ($1, $2)",
        )
        .bind(real)
        .bind(decoy)
        .execute(&mut db)
        .await
        .unwrap();
        for (item, priority) in order {
            sqlx::query(
                "SELECT app.apply_scores($1, 'classified', ARRAY[$2], ARRAY[$3], ARRAY[50::int2])",
            )
            .bind(item)
            .bind(tenant.id)
            .bind(priority)
            .execute(&mut db)
            .await
            .unwrap();
        }
        assert!(
            tenant
                .inbox()
                .await
                .iter()
                .all(|item| item.duplicate_of.is_none())
        );
    }
}
