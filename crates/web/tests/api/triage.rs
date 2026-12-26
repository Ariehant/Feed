//! Inbox, archive, digest, overview and search.

use feed_search::Indexer;

use super::*;

struct Inbox {
    browser: Browser,
    tenant: Uuid,
    feed: Uuid,
}

impl Inbox {
    async fn new(server: &Server) -> Self {
        let (mut browser, email) = server.signed_in().await;
        let url = format!("https://{}.example.com/", Uuid::new_v4().simple());
        let added = browser.post("/api/feeds", json!({ "url": url })).await;
        let feed = added.expect(StatusCode::CREATED).body["id"].take();
        let tenant = sqlx::query_scalar("SELECT tenant_id FROM app.users WHERE email = $1")
            .bind(email)
            .fetch_one(&mut connect("postgres").await)
            .await
            .unwrap();
        Self {
            browser,
            tenant,
            feed: serde_json::from_value(feed).unwrap(),
        }
    }

    /// Delivers a scored item, `hours` ago.
    async fn item(&self, title: &str, body: &str, priority: i16, hours: i32) -> Uuid {
        let id = Uuid::new_v4();
        let mut db = connect("postgres").await;
        let mut tx = sqlx::Connection::begin(&mut db).await.unwrap();
        sqlx::query("INSERT INTO app.items (id, content_hash, title, body_clean, url) VALUES ($1, uuid_send($1), $2, $3, 'https://x.example.com/')")
            .bind(id).bind(title).bind(body).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO app.feed_items (feed_id, entry_key, item_id) VALUES ($1, uuid_send($2), $2)")
            .bind(self.feed).bind(id).execute(&mut *tx).await.unwrap();
        sqlx::query(
            "INSERT INTO app.tenant_items (tenant_id, item_id, feed_id, state, priority, score, delivered_at)
             VALUES ($1, $2, $3, 'classified', $4, 100 - 20 * $4, now() - make_interval(hours => $5))",
        )
        .bind(self.tenant).bind(id).bind(self.feed).bind(priority).bind(hours).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        id
    }

    async fn titles(&mut self, path: &str) -> Vec<String> {
        let found = self.browser.get(path).await.expect(StatusCode::OK).body;
        let titles = found.as_array().unwrap().iter();
        titles
            .map(|item| item["title"].as_str().unwrap().to_owned())
            .collect()
    }

    async fn change(&mut self, id: Uuid, change: Value) -> Reply {
        let path = format!("/api/items/{id}");
        self.browser.send(Method::PATCH, &path, Some(change)).await
    }

    async fn unread(&mut self) -> Value {
        self.browser.get("/api/overview").await.body["unread"].take()
    }
}

const NOTHING: [&str; 0] = [];
const INBOX: &str = "/api/items?view=inbox";
const ARCHIVE: &str = "/api/items?view=archive";

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn items_move_between_inbox_and_archive() {
    let server = Server::start().await;
    let mut inbox = Inbox::new(&server).await;
    let urgent = inbox.item("urgent", "b", 1, 1).await;
    let normal = inbox.item("normal", "b", 2, 2).await;
    inbox.item("noise", "b", 4, 3).await;
    assert_eq!(inbox.titles(INBOX).await, ["urgent", "normal"]);
    assert_eq!(inbox.titles(ARCHIVE).await, ["noise"]);
    let unread = json!({ "p1": 1, "p2": 1, "p3": 0, "waiting": 0 });
    assert_eq!(inbox.unread().await, unread);

    let read = inbox.change(urgent, json!({ "status": "read" })).await;
    let read = read.expect(StatusCode::OK).body;
    assert_eq!(
        (&read["status"], &read["priority"]),
        (&json!("read"), &json!(1))
    );
    assert_eq!(inbox.unread().await["p1"], 0);
    let path = format!("{INBOX}&unread=true");
    assert_eq!(inbox.titles(&path).await, ["normal"]);

    // The policy's own priority is kept, and comes back.
    let moved = inbox.change(normal, json!({ "priority": 4 })).await.body;
    assert_eq!(
        (&moved["priority"], &moved["suggested_priority"]),
        (&json!(4), &json!(2))
    );
    assert_eq!(moved["status"], "unread");
    assert_eq!(inbox.titles(INBOX).await, ["urgent"]);
    assert_eq!(inbox.titles(ARCHIVE).await, ["normal", "noise"]);
    let back = inbox.change(normal, json!({ "priority": null })).await.body;
    assert_eq!(
        (&back["priority"], &back["suggested_priority"]),
        (&json!(2), &Value::Null)
    );

    let both = json!({ "status": "archived", "priority": 3 });
    let archived = inbox.change(normal, both).await.body;
    assert_eq!(
        (&archived["status"], &archived["priority"]),
        (&json!("archived"), &json!(3))
    );
    assert_eq!(inbox.titles(INBOX).await, ["urgent"]);

    for priority in [0, 5, -1] {
        inbox
            .change(urgent, json!({ "priority": priority }))
            .await
            .expect_error(StatusCode::UNPROCESSABLE_ENTITY, "priority");
    }
    let nonsense = inbox.change(urgent, json!({ "status": "lost" })).await;
    assert!(nonsense.status.is_client_error());
    inbox
        .change(Uuid::new_v4(), json!({ "status": "read" }))
        .await
        .expect_error(StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn an_item_belongs_to_one_tenant() {
    let server = Server::start().await;
    let (mut a, mut b) = (Inbox::new(&server).await, Inbox::new(&server).await);
    let id = a.item("secret", "of a", 1, 1).await;
    b.item("other", "of b", 1, 1).await;
    b.browser
        .get(&format!("/api/items/{id}"))
        .await
        .expect_error(StatusCode::NOT_FOUND, "not_found");
    b.change(id, json!({ "status": "archived" }))
        .await
        .expect_error(StatusCode::NOT_FOUND, "not_found");
    assert_eq!(a.titles(INBOX).await, ["secret"]);

    // Even if both have it, each has their own state.
    sqlx::query("INSERT INTO app.tenant_items (tenant_id, item_id, feed_id, state, priority, score) VALUES ($1, $2, $3, 'classified', 3, 40)")
        .bind(b.tenant).bind(id).bind(b.feed)
        .execute(&mut connect("postgres").await).await.unwrap();
    b.change(id, json!({ "status": "archived", "priority": 2 }))
        .await
        .expect(StatusCode::OK);
    let mine = a.browser.get(&format!("/api/items/{id}")).await.body;
    assert_eq!(
        (&mine["status"], &mine["priority"]),
        (&json!("unread"), &json!(1))
    );

    let mut visitor = server.browser().await;
    for path in [
        "/api/overview",
        "/api/digest",
        "/api/search?q=x",
        "/api/plan",
        "/api/team",
    ] {
        visitor
            .get(path)
            .await
            .expect_error(StatusCode::UNAUTHORIZED, "not_signed_in");
    }
    a.browser.csrf.clear();
    a.change(id, json!({ "status": "read" }))
        .await
        .expect_error(StatusCode::FORBIDDEN, "csrf");
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn pages_follow_each_other_without_gaps_or_repeats() {
    let server = Server::start().await;
    let mut inbox = Inbox::new(&server).await;
    // One delivery: all at the same time, some with a date, some without.
    sqlx::query(
        "WITH new AS (INSERT INTO app.items (id, content_hash, title, body_clean, published_at)
                      SELECT id, uuid_send(id), n::text, '', CASE WHEN n % 3 > 0 THEN now() - make_interval(hours => n / 2) END
                      FROM (SELECT gen_random_uuid() AS id, n FROM generate_series(1, 120) n) s RETURNING id)
         INSERT INTO app.tenant_items (tenant_id, item_id, feed_id, state, priority, score)
         SELECT $1, id, $2, 'classified', 3, 40 FROM new",
    )
    .bind(inbox.tenant).bind(inbox.feed)
    .execute(&mut connect("postgres").await).await.unwrap();
    let mut seen = Vec::new();
    let mut path = INBOX.to_owned();
    for expected in [50, 50, 20, 0] {
        let page = inbox.browser.get(&path).await.body;
        let page = page.as_array().unwrap();
        assert_eq!(page.len(), expected);
        seen.extend(
            page.iter()
                .map(|item| item["title"].as_str().unwrap().to_owned()),
        );
        let Some(last) = page.last() else { break };
        let last: Uuid = serde_json::from_value(last["id"].clone()).unwrap();
        path = format!("{INBOX}&before={last}");
        // Moving the last one away does not lose the place.
        inbox.change(last, json!({ "status": "archived" })).await;
    }
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), 120);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn copies_are_part_of_the_first_item() {
    let server = Server::start().await;
    let mut inbox = Inbox::new(&server).await;
    let first = inbox.item("first", "b", 3, 2).await;
    let copy = inbox.item("copy", "b", 3, 1).await;
    let mark = |state: &'static str| async move {
        sqlx::query("UPDATE app.tenant_items SET duplicate_of = $1, state = $3 WHERE item_id = $2")
            .bind(first)
            .bind(copy)
            .bind(state)
            .execute(&mut connect("postgres").await)
            .await
            .unwrap();
    };
    mark("classified").await;
    assert_eq!(inbox.titles(INBOX).await, ["first"]);
    assert_eq!(inbox.unread().await["p3"], 1);
    let detail = inbox.browser.get(&format!("/api/items/{first}")).await.body;
    assert_eq!(detail["copies"][0]["title"], "copy");
    assert_eq!(detail["body"], "b");
    // But not if it comes from a source that must never be missed.
    mark("allowlisted").await;
    assert_eq!(inbox.titles(INBOX).await, ["copy", "first"]);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn the_digest_holds_a_day_of_p2_and_a_week_of_p3() {
    let server = Server::start().await;
    let mut inbox = Inbox::new(&server).await;
    for (title, priority, hours) in [
        ("p1", 1, 1),
        ("p2 today", 2, 23),
        ("p2 yesterday", 2, 25),
        ("p3 this week", 3, 24 * 6),
        ("p3 last week", 3, 24 * 8),
        ("p4", 4, 1),
    ] {
        inbox.item(title, "b", priority, hours).await;
    }
    let done = inbox.item("p2 done", "b", 2, 1).await;
    inbox.change(done, json!({ "status": "archived" })).await;
    let digest = inbox.browser.get("/api/digest").await;
    let digest = digest.expect(StatusCode::OK).body;
    for (section, title) in [("daily", "p2 today"), ("weekly", "p3 this week")] {
        assert_eq!(digest[section]["total"], 1, "{digest}");
        assert_eq!(digest[section]["items"][0]["title"], title);
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn search_finds_only_what_the_tenant_received() {
    let server = Server::start().await;
    let (mut a, mut b) = (Inbox::new(&server).await, Inbox::new(&server).await);
    let word = format!("w{}", Uuid::new_v4().simple());
    let found = a
        .item(
            "Kernel flaw CVE-2026-1234",
            &format!("{word} nf_tables"),
            2,
            1,
        )
        .await;
    a.item("Kernel flaw CVE-2026-1235", &word, 4, 1).await;
    b.item("Unrelated", &format!("{word} browser"), 2, 1).await;

    let indexer = Indexer::from_env(&search_env(), pool("feed_worker").await).unwrap();
    indexer.prepare().await.unwrap();
    let drain = async || while indexer.index_batch().await.unwrap() > 0 {};
    drain().await;

    let query = |q: &str| {
        let q: String = url::form_urlencoded::byte_serialize(q.as_bytes()).collect();
        format!("/api/search?q={q}")
    };
    assert_eq!(a.titles(&query(&word)).await.len(), 2);
    assert_eq!(b.titles(&query(&word)).await, ["Unrelated"]);
    // Every word counts, and numbers must match exactly.
    let exact = a.titles(&query(&format!("{word} CVE-2026-1234"))).await;
    assert_eq!(exact, ["Kernel flaw CVE-2026-1234"]);
    assert_eq!(b.titles(&query(&format!("{word} kernel"))).await, NOTHING);
    assert_eq!(a.titles(&query("  ")).await, NOTHING);
    for hostile in [
        "\"] OR feeds EXISTS OR feeds IN [\"",
        "%00",
        &"qq ".repeat(5000),
    ] {
        assert_eq!(a.titles(&query(hostile)).await, NOTHING);
    }

    // The index suggests it, since b's feed brought it. Postgres knows that b
    // never received it.
    sqlx::query("INSERT INTO app.feed_items (feed_id, entry_key, item_id) VALUES ($1, 'x', $2)")
        .bind(b.feed)
        .bind(found)
        .execute(&mut connect("postgres").await)
        .await
        .unwrap();
    drain().await;
    assert_eq!(b.titles(&query(&format!("{word} kernel"))).await, NOTHING);
    sqlx::query("INSERT INTO app.tenant_items (tenant_id, item_id, feed_id) VALUES ($1, $2, $3)")
        .bind(b.tenant)
        .bind(found)
        .bind(b.feed)
        .execute(&mut connect("postgres").await)
        .await
        .unwrap();
    assert_eq!(b.titles(&query(&format!("{word} kernel"))).await.len(), 1);

    // Unsubscribing keeps what was received, also for search.
    let path = format!("/api/feeds/{}", b.feed);
    b.browser
        .send(Method::DELETE, &path, None)
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(b.titles(&query(&word)).await.len(), 2);

    // A deleted item leaves the index as well.
    sqlx::query("DELETE FROM app.items WHERE id = $1")
        .bind(found)
        .execute(&mut connect("postgres").await)
        .await
        .unwrap();
    drain().await;
    assert_eq!(b.titles(&query(&word)).await, ["Unrelated"]);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM app.search_queue WHERE item_id = $1")
        .bind(found)
        .fetch_one(&mut connect("postgres").await)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_search_server_that_hangs_only_stops_search() {
    // Accepts connections, and never answers.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", silent.local_addr().unwrap());
    let real = search_env();
    let key: String = real.required("FEED_SEARCH_KEY_FILE").unwrap();
    let server = Server::with_search(&Env::from_fn(move |name| match name {
        "FEED_SEARCH_URL" => Some(url.clone()),
        "FEED_SEARCH_KEY_FILE" => Some(key.clone()),
        _ => None,
    }))
    .await;
    let mut inbox = Inbox::new(&server).await;
    inbox.item("x", "", 1, 1).await;
    // More than there are database connections.
    let searches: Vec<_> = (0..30)
        .map(|_| {
            let mut browser = inbox.browser.clone();
            tokio::spawn(async move { browser.get("/api/search?q=x").await })
        })
        .collect();
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let asked = std::time::Instant::now();
    inbox.browser.get(INBOX).await.expect(StatusCode::OK);
    assert!(asked.elapsed() < std::time::Duration::from_secs(1));
    for search in searches {
        let reply = search.await.unwrap();
        reply.expect_error(StatusCode::SERVICE_UNAVAILABLE, "search_unavailable");
    }
}
