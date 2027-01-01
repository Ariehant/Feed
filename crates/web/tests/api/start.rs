//! Starter packs, imported lists, and the introduction.

use super::*;

async fn import(browser: &mut Browser, document: String) -> Reply {
    // `send` only knows JSON, and the server does not look at the type.
    let cookies: Vec<String> = browser
        .cookies
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    let request = Request::post("/api/opml")
        .header(header::COOKIE, cookies.join("; "))
        .header("x-csrf-token", &browser.csrf)
        .header(header::CONTENT_LENGTH, document.len())
        .body(Body::from(document))
        .unwrap();
    let response = browser.app.clone().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, usize::MAX).await.unwrap();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

fn opml(urls: &[String]) -> String {
    let feeds: Vec<_> = urls
        .iter()
        .map(|url| format!("<outline type='rss' xmlUrl='{url}'/>"))
        .collect();
    format!("<opml version='2.0'><body>{}</body></opml>", feeds.concat())
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn packs_are_added_as_far_as_the_plan_goes() {
    let server = Server::start().await;
    let (mut browser, email) = server.signed_in().await;
    let packs = browser.get("/api/packs").await.expect(StatusCode::OK).body;
    assert_eq!(packs["packs"].as_array().unwrap().len(), 5);
    assert_eq!(packs["room"], 3);

    let chosen = || json!({ "packs": ["crypto", "blue"] });
    let added = browser.post("/api/packs", chosen()).await;
    let added = added.expect(StatusCode::OK).body;
    assert_eq!(
        added,
        json!({ "added": 3, "known": 0, "left_out": 11, "refused": 0 })
    );
    let feeds = browser.get("/api/feeds").await.body;
    let mut titles: Vec<_> = feeds
        .as_array()
        .unwrap()
        .iter()
        .map(|feed| feed["title"].as_str())
        .collect();
    titles.sort_unstable();
    assert_eq!(
        titles,
        [
            Some("CISA known exploited vulnerabilities"),
            Some("Cloudflare on post-quantum"),
            Some("IACR ePrint")
        ]
    );
    // Its publisher asks not to be asked more than once a day.
    let eprint = feeds
        .as_array()
        .unwrap()
        .iter()
        .find(|feed| feed["title"] == "IACR ePrint");
    assert_eq!(eprint.unwrap()["poll_minutes"], 1440);

    let again = browser
        .post("/api/packs", chosen())
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        again,
        json!({ "added": 0, "known": 3, "left_out": 11, "refused": 0 })
    );
    execute(
        "UPDATE app.tenants SET plan = 'pro'
         WHERE id = (SELECT tenant_id FROM app.users WHERE email = $1)",
        &email,
    )
    .await;
    let rest = browser
        .post("/api/packs", chosen())
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        rest,
        json!({ "added": 11, "known": 3, "left_out": 0, "refused": 0 })
    );
    let feeds = browser.get("/api/feeds").await.body;
    assert!(
        feeds
            .as_array()
            .unwrap()
            .iter()
            .all(|feed| feed["suspended"] == false)
    );

    for packs in [
        json!(["kernel", "nonsense"]),
        json!([]),
        json!(vec!["kernel"; 1000]),
    ] {
        let refused = browser.post("/api/packs", json!({ "packs": packs })).await;
        refused.expect_error(StatusCode::NOT_FOUND, "not_found");
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_list_from_another_reader_can_be_imported() {
    let server = Server::start().await;
    let (mut browser, email) = server.signed_in().await;
    execute(
        "UPDATE app.tenants SET plan = 'team'
         WHERE id = (SELECT tenant_id FROM app.users WHERE email = $1)",
        &email,
    )
    .await;
    let name = Uuid::new_v4().simple();
    let mut urls: Vec<_> = (0..600)
        .map(|n| format!("https://{name}.example.com/{n}"))
        .collect();
    urls.push("http://169.254.169.254/".to_owned());
    let started = std::time::Instant::now();
    let reply = import(&mut browser, opml(&urls))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        reply,
        json!({ "added": 500, "known": 0, "left_out": 100, "refused": 1 })
    );
    // Requests are cut off after 15 seconds.
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    let reply = import(&mut browser, opml(&urls[..2]))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        reply,
        json!({ "added": 0, "known": 2, "left_out": 0, "refused": 0 })
    );

    let refused = import(&mut browser, "<html></html>".to_owned()).await;
    refused.expect_error(StatusCode::UNPROCESSABLE_ENTITY, "opml");
    let large = import(&mut browser, " ".repeat(1024 * 1024 + 1)).await;
    assert_eq!(large.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn samples_fill_an_empty_inbox_until_something_real_arrives() {
    let server = Server::start().await;
    let (mut browser, email) = server.signed_in().await;
    let overview = browser.get("/api/overview").await.body;
    assert_eq!(
        (&overview["onboarding"], &overview["samples"]),
        (&json!(true), &json!(false))
    );
    for _ in 0..2 {
        let reply = browser.post("/api/onboarding", json!({})).await;
        reply.expect(StatusCode::NO_CONTENT);
    }
    let overview = browser.get("/api/overview").await.body;
    assert_eq!(
        (&overview["onboarding"], &overview["samples"]),
        (&json!(false), &json!(true))
    );
    let items = browser.get("/api/items").await.body;
    let mut priorities: Vec<_> = items
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["priority"].as_i64())
        .collect();
    priorities.sort_unstable();
    assert_eq!(priorities, [Some(1), Some(2), Some(3), Some(4)]);
    assert!(
        items
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["summary"].is_string())
    );

    // They are items like any other, but only one's own.
    let id = items[0]["id"].as_str().unwrap();
    let change = Some(json!({ "status": "archived" }));
    let path = format!("/api/items/{id}");
    browser
        .send(Method::PATCH, &path, change)
        .await
        .expect(StatusCode::OK);
    let (mut stranger, _) = server.signed_in().await;
    stranger
        .get(&path)
        .await
        .expect_error(StatusCode::NOT_FOUND, "not_found");

    let purge = async || {
        let mut worker = connect("feed_worker").await;
        sqlx::query("SELECT app.purge_expired()")
            .execute(&mut worker)
            .await
            .unwrap();
    };
    purge().await;
    assert_eq!(browser.get("/api/overview").await.body["samples"], true);
    execute(
        "WITH feed AS (INSERT INTO app.feeds (id, url, adapter, host)
                       VALUES (gen_random_uuid(), gen_random_uuid()::text, 'rss', 'x') RETURNING id),
              item AS (INSERT INTO app.items (id, content_hash, title, body_clean)
                       VALUES (gen_random_uuid(), uuid_send(gen_random_uuid()), 'Real', '') RETURNING id)
         INSERT INTO app.tenant_items (tenant_id, item_id, feed_id)
         SELECT (SELECT tenant_id FROM app.users WHERE email = $1), item.id, feed.id FROM feed, item",
        &email,
    )
    .await;
    purge().await;
    let items = browser.get("/api/items").await.body;
    assert_eq!(
        (items.as_array().unwrap().len(), &items[0]["title"]),
        (1, &json!("Real"))
    );
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn samples_can_be_removed() {
    let server = Server::start().await;
    let (mut browser, _) = server.signed_in().await;
    browser
        .post("/api/onboarding", json!({}))
        .await
        .expect(StatusCode::NO_CONTENT);
    let reply = browser.send(Method::DELETE, "/api/samples", None).await;
    reply.expect(StatusCode::NO_CONTENT);
    assert_eq!(browser.get("/api/items").await.body, json!([]));
    // They do not come back.
    browser
        .post("/api/onboarding", json!({}))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(browser.get("/api/items").await.body, json!([]));
}
