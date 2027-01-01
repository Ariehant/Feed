//! Setting up notifications. How they are sent is tested in
//! `crates/push/tests/push.rs`.

use super::*;

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_topic_is_shown_once_and_never_again() {
    let server = Server::start().await;
    let (mut browser, email) = server.signed_in().await;
    let push = browser.get("/api/push").await.expect(StatusCode::OK).body;
    assert_eq!(push["allowed"], json!(["ntfy"]));
    assert_eq!(
        (&push["ntfy"], &push["schedule"]),
        (&Value::Null, &Value::Null)
    );

    let created = browser.post("/api/push/ntfy", json!({})).await;
    let created = created.expect(StatusCode::CREATED).body;
    let name = created["name"].as_str().unwrap();
    // What ntfy allows, and not one that the app takes for its own.
    assert!(name.len() <= 64 && name.starts_with("feed-"), "{name}");
    assert!(
        name.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    );
    assert_eq!(created["url"], format!("https://ntfy.sh/{name}"));
    assert!(created["qr_path"].as_str().unwrap().starts_with('M'));

    let push = browser.get("/api/push").await;
    assert_eq!(push.headers[header::CACHE_CONTROL], "no-store");
    assert!(!push.body.to_string().contains(name));
    assert!(push.body["ntfy"]["created_at"].is_string());
    assert_eq!(push.body["schedule"]["time_zone"], "UTC");

    // Not even the database has it in the clear.
    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT address FROM app.push_channels WHERE tenant_id =
             (SELECT tenant_id FROM app.users WHERE email = $1)",
    )
    .bind(&email)
    .fetch_one(&mut connect("postgres").await)
    .await
    .unwrap();
    assert!(!stored.windows(5).any(|part| part == b"feed-"));

    let schedule = json!({ "time_zone": "Europe/Berlin", "hour": 7 });
    let reply = browser
        .send(Method::PUT, "/api/push/schedule", Some(schedule))
        .await;
    reply.expect(StatusCode::NO_CONTENT);
    let wrong = json!({ "time_zone": "Mars", "hour": 7 });
    let reply = browser
        .send(Method::PUT, "/api/push/schedule", Some(wrong))
        .await;
    reply.expect_error(StatusCode::UNPROCESSABLE_ENTITY, "schedule");

    let reply = browser.post("/api/push/ntfy/test", json!({})).await;
    reply.expect(StatusCode::ACCEPTED);
    let reply = browser.post("/api/push/ntfy/test", json!({})).await;
    reply.expect_error(StatusCode::TOO_MANY_REQUESTS, "too_soon");
    let reply = browser.send(Method::DELETE, "/api/push/ntfy", None).await;
    reply.expect(StatusCode::NO_CONTENT);
    let reply = browser.post("/api/push/ntfy/test", json!({})).await;
    reply.expect_error(StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn the_plan_decides_about_webhooks_and_email() {
    let server = Server::start().await;
    let (mut browser, email) = server.signed_in().await;
    let hook = || Some(json!({ "url": "https://hook.example.com/x" }));
    let on = || Some(json!({ "on": true }));
    let reply = browser.send(Method::PUT, "/api/push/webhook", hook()).await;
    reply.expect_error(StatusCode::FORBIDDEN, "plan");
    let reply = browser.send(Method::PUT, "/api/push/email", on()).await;
    reply.expect_error(StatusCode::FORBIDDEN, "plan");

    execute(
        "UPDATE app.tenants SET plan = 'team'
         WHERE id = (SELECT tenant_id FROM app.users WHERE email = $1)",
        &email,
    )
    .await;
    let reply = browser.send(Method::PUT, "/api/push/webhook", hook()).await;
    let secret = reply.expect(StatusCode::OK).body["secret"].take();
    assert_eq!(secret.as_str().unwrap().len(), 43);
    for url in [
        "http://hook.example.com/",
        "https://127.0.0.1/",
        "https://postgres:5432/",
    ] {
        let body = Some(json!({ "url": url }));
        let reply = browser.send(Method::PUT, "/api/push/webhook", body).await;
        reply.expect_error(StatusCode::UNPROCESSABLE_ENTITY, "https_only");
    }
    let reply = browser.send(Method::PUT, "/api/push/email", on()).await;
    reply.expect(StatusCode::NO_CONTENT);
    let push = browser.get("/api/push").await.body;
    assert_eq!(push["email"], json!({ "mine": true, "members": 1 }));
    assert!(push["webhook"]["created_at"].is_string());
    assert!(!push.to_string().contains("hook.example.com"));
}
