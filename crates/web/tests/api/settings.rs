//! Keywords, own models and the priority filter. What they do to an item is
//! tested in `crates/classify/tests/pipeline.rs`.

use super::*;

async fn put(browser: &mut Browser, path: &str, body: Value) -> Reply {
    browser.send(Method::PUT, path, Some(body)).await
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn keywords_are_normalised_and_limited() {
    let server = Server::start().await;
    let (mut browser, _) = server.signed_in().await;
    let (mut other, _) = server.signed_in().await;
    let empty = json!({ "keywords": [], "p1_last_day": 0, "too_many_p1": false });
    assert_eq!(
        browser.get("/api/policy").await.expect(StatusCode::OK).body,
        empty
    );

    let keywords = json!({ "keywords": ["Use-After-Free", " Linux  Kernel ", "linux kernel"] });
    put(&mut browser, "/api/policy", keywords)
        .await
        .expect(StatusCode::NO_CONTENT);
    let policy = browser.get("/api/policy").await.body;
    assert_eq!(
        policy["keywords"],
        json!(["linux kernel", "use-after-free"])
    );
    assert_eq!(other.get("/api/policy").await.body, empty);

    let many: Vec<String> = (0..101).map(|n| format!("word{n}")).collect();
    for refused in [
        json!(["x"]),
        json!(["--"]),
        json!([""]),
        json!(["x".repeat(65)]),
        json!(many),
    ] {
        let reply = put(&mut browser, "/api/policy", json!({ "keywords": refused })).await;
        reply.expect_error(StatusCode::UNPROCESSABLE_ENTITY, "keywords");
    }
    assert_eq!(browser.get("/api/policy").await.body, policy);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn too_many_urgent_items_raise_a_warning() {
    let server = Server::start().await;
    let (mut browser, email) = server.signed_in().await;
    let feed = json!({ "url": format!("https://{}.example.com/", Uuid::new_v4().simple()), "allowlisted": true });
    browser
        .post("/api/feeds", feed)
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(browser.get("/api/feeds").await.body[0]["allowlisted"], true);
    for (count, warned) in [("15", false), ("1", true)] {
        let mut db = connect("postgres").await;
        sqlx::query(
            "WITH new AS (INSERT INTO app.items (id, content_hash, title, body_clean)
                          SELECT id, uuid_send(id), 'x', ''
                          FROM (SELECT gen_random_uuid() AS id FROM generate_series(1, $2::int)) n
                          RETURNING id)
             INSERT INTO app.tenant_items (tenant_id, item_id, feed_id, state, priority, score)
             SELECT s.tenant_id, new.id, s.feed_id, 'allowlisted', 1, 100
             FROM new, app.subscriptions s JOIN app.users u ON u.tenant_id = s.tenant_id
             WHERE u.email = $1",
        )
        .bind(&email)
        .bind(count.parse::<i32>().unwrap())
        .execute(&mut db)
        .await
        .unwrap();
        assert_eq!(browser.get("/api/policy").await.body["too_many_p1"], warned);
    }
    let urgent = browser.get("/api/items?priority=1").await.body;
    assert_eq!(urgent.as_array().unwrap().len(), 16);
    assert_eq!(
        (&urgent[0]["priority"], &urgent[0]["state"]),
        (&json!(1), &json!("allowlisted"))
    );
    assert_eq!(browser.get("/api/items?priority=2").await.body, json!([]));
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn an_own_model_needs_a_plan_and_its_key_is_never_shown() {
    let server = Server::start().await;
    let (mut browser, email) = server.signed_in().await;
    let model = |endpoint: &str| json!({ "endpoint": endpoint, "model": "m-1", "api_key": "sk-very-secret" });
    let good = model("https://llm.example.com/v1");
    let refused = put(&mut browser, "/api/model", good.clone()).await;
    refused.expect_error(StatusCode::FORBIDDEN, "plan");

    execute("UPDATE app.tenants SET plan = 'pro' WHERE id = (SELECT tenant_id FROM app.users WHERE email = $1)", &email).await;
    for endpoint in [
        "http://llm.example.com/v1",
        "https://127.0.0.1/v1",
        "https://postgres:5432/v1",
        "https://10.0.0.8/",
        "x",
    ] {
        let refused = put(&mut browser, "/api/model", model(endpoint)).await;
        refused.expect_error(StatusCode::UNPROCESSABLE_ENTITY, "url_not_allowed");
    }
    for (field, value) in [
        ("model", " "),
        ("api_key", ""),
        ("api_key", "a\r\nx-header: b"),
    ] {
        let mut body = good.clone();
        body[field] = json!(value);
        let refused = put(&mut browser, "/api/model", body).await;
        refused.expect_error(StatusCode::UNPROCESSABLE_ENTITY, field);
    }

    // Twice, since the second replaces the first.
    for _ in 0..2 {
        put(&mut browser, "/api/model", good.clone())
            .await
            .expect(StatusCode::NO_CONTENT);
    }
    let status = browser.get("/api/model").await.expect(StatusCode::OK).body;
    let own =
        json!({ "endpoint": "https://llm.example.com/v1", "model": "m-1", "last_error": null });
    let expected =
        json!({ "own_allowed": true, "own": own, "calls_today": 0, "daily_quota": 5000 });
    assert_eq!(status, expected);

    let (mut other, _) = server.signed_in().await;
    assert_eq!(other.get("/api/model").await.body["own"], Value::Null);
    let removed = browser.send(Method::DELETE, "/api/model", None).await;
    removed.expect(StatusCode::NO_CONTENT);
    assert_eq!(browser.get("/api/model").await.body["own"], Value::Null);

    let mut visitor = server.browser().await;
    for path in ["/api/model", "/api/policy"] {
        visitor
            .get(path)
            .await
            .expect_error(StatusCode::UNAUTHORIZED, "not_signed_in");
    }
    browser.csrf.clear();
    put(&mut browser, "/api/model", good)
        .await
        .expect_error(StatusCode::FORBIDDEN, "csrf");
}
