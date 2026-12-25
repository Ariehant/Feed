//! Subscriptions, webhooks and the inbox. What happens to a feed after that is
//! tested in `crates/ingest/tests/pool.rs`.

use super::*;

fn url() -> String {
    format!("https://{}.example.com/feed", Uuid::new_v4().simple())
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn feeds_can_be_added_changed_and_removed() {
    let server = Server::start().await;
    let (mut browser, _) = server.signed_in().await;
    let url = url();
    let added = browser.post("/api/feeds", json!({ "url": url })).await;
    let id = added.expect(StatusCode::CREATED).body["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let again = browser
        .post("/api/feeds", json!({ "url": format!("{url}#x") }))
        .await;
    again.expect_error(StatusCode::CONFLICT, "already_subscribed");

    let feeds = browser.get("/api/feeds").await.expect(StatusCode::OK).body;
    assert_eq!(feeds[0]["url"], url);
    assert_eq!(feeds[0]["health"], "pending");
    assert_eq!(feeds[0]["enabled"], true);

    let path = format!("/api/feeds/{id}");
    let changes = json!({ "enabled": false, "poll_minutes": 60 });
    let reply = browser.send(Method::PATCH, &path, Some(changes)).await;
    reply.expect(StatusCode::NO_CONTENT);
    for minutes in [14, 1441, -1, i32::MIN] {
        let changes = Some(json!({ "poll_minutes": minutes }));
        let refused = browser.send(Method::PATCH, &path, changes).await;
        refused.expect_error(StatusCode::UNPROCESSABLE_ENTITY, "poll_interval");
    }
    let feeds = browser.get("/api/feeds").await.body;
    assert_eq!(
        (&feeds[0]["enabled"], &feeds[0]["poll_minutes"]),
        (&json!(false), &json!(60))
    );

    browser
        .send(Method::DELETE, &path, None)
        .await
        .expect(StatusCode::NO_CONTENT);
    let gone = browser.send(Method::DELETE, &path, None).await;
    gone.expect_error(StatusCode::NOT_FOUND, "not_found");
    assert_eq!(browser.get("/api/feeds").await.body, json!([]));
    assert_eq!(
        browser.get("/api/items").await.expect(StatusCode::OK).body,
        json!([])
    );
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn urls_that_reach_inside_are_refused_at_once() {
    let server = Server::start().await;
    let (mut browser, _) = server.signed_in().await;
    for url in [
        "http://127.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/",
        "http://[::1]/",
        "http://postgres:5432/",
        "file:///run/secrets/kek",
        "webhook:00000000-0000-0000-0000-000000000000",
        "",
    ] {
        let refused = browser.post("/api/feeds", json!({ "url": url })).await;
        refused.expect_error(StatusCode::UNPROCESSABLE_ENTITY, "url_not_allowed");
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn feeds_belong_to_one_tenant_and_need_a_session() {
    let server = Server::start().await;
    let (mut alice, _) = server.signed_in().await;
    let (mut mallory, _) = server.signed_in().await;
    let added = alice.post("/api/feeds", json!({ "url": url() })).await;
    let path = format!("/api/feeds/{}", added.body["id"].as_str().unwrap());
    assert_eq!(mallory.get("/api/feeds").await.body, json!([]));
    for (method, body) in [
        (Method::DELETE, None),
        (Method::PATCH, Some(json!({ "enabled": false }))),
    ] {
        let refused = mallory.send(method, &path, body).await;
        refused.expect_error(StatusCode::NOT_FOUND, "not_found");
    }
    assert_eq!(alice.get("/api/feeds").await.body[0]["enabled"], true);

    let mut visitor = server.browser().await;
    for path in ["/api/feeds", "/api/items"] {
        let refused = visitor.get(path).await;
        refused.expect_error(StatusCode::UNAUTHORIZED, "not_signed_in");
    }
    alice.csrf.clear();
    let refused = alice.post("/api/feeds", json!({ "url": url() })).await;
    refused.expect_error(StatusCode::FORBIDDEN, "csrf");
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn webhooks_accept_signed_documents_only() {
    use hmac::{Hmac, KeyInit, Mac};
    let server = Server::start().await;
    let (mut browser, _) = server.signed_in().await;
    let unnamed = browser.post("/api/webhooks", json!({ "name": " " })).await;
    unnamed.expect_error(StatusCode::UNPROCESSABLE_ENTITY, "name");
    let hook = browser.post("/api/webhooks", json!({ "name": "CI" })).await;
    let hook = hook.expect(StatusCode::CREATED).body;
    let feeds = browser.get("/api/feeds").await.body;
    assert_eq!(
        (&feeds[0]["title"], &feeds[0]["adapter"]),
        (&json!("CI"), &json!("webhook"))
    );

    let body = "<rss version='2.0'><channel/></rss>";
    let mut mac =
        Hmac::<sha2::Sha256>::new_from_slice(hook["secret"].as_str().unwrap().as_bytes()).unwrap();
    mac.update(body.as_bytes());
    let tag = data_encoding::HEXLOWER.encode(&mac.finalize().into_bytes());
    let send = async |path: &str, signature: String| {
        // Neither cookies nor a CSRF token.
        let request = Request::post(path)
            .header("x-hub-signature-256", signature)
            .body(Body::from(body))
            .unwrap();
        server.app.clone().oneshot(request).await.unwrap().status()
    };
    let path = hook["path"].as_str().unwrap();
    assert_eq!(
        send(path, format!("sha256={tag}")).await,
        StatusCode::ACCEPTED
    );
    assert_eq!(
        send(path, "sha256=00".to_owned()).await,
        StatusCode::UNAUTHORIZED
    );
    let unknown = format!("/api/hooks/{}", Uuid::new_v4());
    assert_eq!(
        send(&unknown, format!("sha256={tag}")).await,
        StatusCode::UNAUTHORIZED
    );
}
