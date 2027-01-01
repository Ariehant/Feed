//! What the owner sees of the audit log, and the export.

use super::*;

/// The newest entries, as `(action, email, details)`.
async fn log(browser: &mut Browser) -> Vec<(String, Option<String>, Value)> {
    let entries = browser.get("/api/audit").await.expect(StatusCode::OK).body;
    let text = |value: &Value| value.as_str().map(str::to_owned);
    let entry = |entry: &Value| {
        (
            text(&entry["action"]).unwrap(),
            text(&entry["email"]),
            entry["details"].clone(),
        )
    };
    entries.as_array().unwrap().iter().map(entry).collect()
}

/// Does one of everything that is on record. Returns the path of a source that was
/// added and removed.
async fn do_everything(owner: &mut Browser, host: &str) -> String {
    let feed = json!({ "url": format!("https://{host}/feed?key=private-feed-key") });
    let feed = owner
        .post("/api/feeds", feed)
        .await
        .expect(StatusCode::CREATED);
    let feed = format!("/api/feeds/{}", feed.body["id"].as_str().unwrap());
    let change = Some(json!({ "allowlisted": true }));
    let change = owner.send(Method::PATCH, &feed, change).await;
    change.expect(StatusCode::NO_CONTENT);
    for (method, path, body, expected) in [
        (
            Method::PUT,
            "/api/policy",
            json!({ "keywords": ["Kernel", "rust"] }),
            204,
        ),
        // Nothing is different, so nothing is on record.
        (
            Method::PUT,
            "/api/policy",
            json!({ "keywords": ["kernel", "RUST"] }),
            204,
        ),
        (
            Method::PUT,
            "/api/policy",
            json!({ "keywords": ["rust", "wasm"] }),
            204,
        ),
        (
            Method::PUT,
            "/api/model",
            json!({ "endpoint": "https://model.test/v1/private-path", "model": "m", "api_key": "sk-private-key" }),
            204,
        ),
        (Method::DELETE, "/api/model", json!(null), 204),
        (Method::DELETE, "/api/model", json!(null), 204),
        (Method::PUT, "/api/push/email", json!({ "on": true }), 204),
        (Method::PUT, "/api/push/email", json!({ "on": true }), 204),
        (
            Method::PUT,
            "/api/push/schedule",
            json!({ "time_zone": "Asia/Tokyo", "hour": 7 }),
            204,
        ),
        (
            Method::PUT,
            "/api/push/schedule",
            json!({ "time_zone": "Asia/Tokyo", "hour": 7 }),
            204,
        ),
        (
            Method::PUT,
            "/api/push/webhook",
            json!({ "url": "https://hook.test/private-path" }),
            200,
        ),
        (Method::DELETE, "/api/push/webhook", json!(null), 204),
        (
            Method::POST,
            "/api/team/invitations",
            json!({ "email": "new@example.com" }),
            201,
        ),
        (Method::DELETE, feed.as_str(), json!(null), 204),
    ] {
        let reply = owner.send(method, path, Some(body)).await;
        assert_eq!(reply.status, expected, "{path}: {reply:?}");
    }
    feed
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn the_owner_sees_who_did_what() {
    let server = Server::start().await;
    let (mut owner, email) = server.signed_in().await;
    execute(
        "UPDATE app.tenants SET plan = 'team'
         WHERE id = (SELECT tenant_id FROM app.users WHERE email = $1)",
        &email,
    )
    .await;
    let refused = server.browser().await.login(&email, NEW_PASSWORD).await;
    refused.expect_error(StatusCode::UNAUTHORIZED, "invalid_credentials");
    let host = format!("{}.example.com", Uuid::new_v4().simple());
    let feed = do_everything(&mut owner, &host).await;

    let found = log(&mut owner).await;
    let source = |mut more: Value| {
        more["id"] = json!(feed.rsplit('/').next());
        more["host"] = json!(host);
        more["title"] = json!(null);
        more
    };
    let by_owner = [
        ("source.removed", source(json!({}))),
        ("team.invited", json!({ "email": "new@example.com" })),
        ("push.channel_removed", json!({ "channel": "webhook" })),
        (
            "push.channel_set",
            json!({ "channel": "webhook", "host": "hook.test" }),
        ),
        (
            "push.schedule_changed",
            json!({ "time_zone": "Asia/Tokyo", "hour": 7 }),
        ),
        ("push.email_on", json!({})),
        ("model.key_removed", json!({})),
        (
            "model.key_set",
            json!({ "host": "model.test", "model": "m" }),
        ),
        (
            "policy.changed",
            json!({ "added": ["wasm"], "removed": ["kernel"] }),
        ),
        (
            "policy.changed",
            json!({ "added": ["kernel", "rust"], "removed": [] }),
        ),
        (
            "source.changed",
            source(json!({ "now": { "allowlisted": true } })),
        ),
        ("source.added", source(json!({ "allowlisted": false }))),
    ];
    for (found, (action, details)) in found.iter().zip(by_owner) {
        let expected = (action.to_owned(), Some(email.clone()), details);
        assert_eq!(*found, expected);
    }
    let rest: Vec<_> = found[12..]
        .iter()
        .map(|(action, email, _)| (action.as_str(), email.is_some()))
        .collect();
    assert_eq!(
        rest,
        [
            // It may have been anybody.
            ("sign_in.failed", false),
            ("plan.changed", false),
            ("sign_in.completed", true),
            ("account.verified", true),
            ("account.created", true),
        ]
    );
    // An entry stays, so a secret in it would, too.
    let text = format!("{found:?}");
    assert!(!text.contains("private"), "{text}");
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn the_log_goes_on_page_by_page_and_only_for_owners() {
    let server = Server::start().await;
    let (mut owner, email) = server.signed_in().await;
    let entries = owner
        .get("/api/audit?before=3")
        .await
        .expect(StatusCode::OK);
    let seqs: Vec<_> = entries
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["seq"].clone())
        .collect();
    assert_eq!(seqs, [2, 1]);
    assert_eq!(entries.body[0]["ip"], owner.ip);
    assert_eq!(entries.headers[header::CACHE_CONTROL], "no-store");

    // Others see nothing of it, and members are not shown theirs.
    let (mut other, _) = server.signed_in().await;
    assert_eq!(log(&mut other).await.len(), 3);
    execute(
        "UPDATE app.users SET role = 'member' WHERE email = $1",
        &email,
    )
    .await;
    for path in ["/api/audit", "/api/export"] {
        owner
            .get(path)
            .await
            .expect_error(StatusCode::FORBIDDEN, "forbidden");
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn an_export_has_everything_but_secrets() {
    let server = Server::start().await;
    let (mut owner, email) = server.signed_in().await;
    let feed = json!({ "url": format!("https://{}.example.com/feed", Uuid::new_v4().simple()) });
    owner
        .post("/api/feeds", feed.clone())
        .await
        .expect(StatusCode::CREATED);
    let hook = owner.post("/api/webhooks", json!({ "name": "Hook" })).await;
    let secret = hook.expect(StatusCode::CREATED).body["secret"].clone();
    owner
        .post("/api/push/ntfy", json!({}))
        .await
        .expect(StatusCode::CREATED);
    owner.enable_totp().await;
    // More than one page of items.
    for sql in [
        "INSERT INTO app.items (id, title, body_clean, content_hash)
         SELECT md5($1 || n)::uuid, 'Item ' || n, 'the \"text\"', sha256(($1 || n)::bytea)
         FROM generate_series(1, 1500) n",
        "INSERT INTO app.tenant_items (tenant_id, item_id, feed_id, state, priority, score)
         SELECT u.tenant_id, md5($1 || n)::uuid, s.feed_id, 'unclassified', 3, 50
         FROM app.users u CROSS JOIN generate_series(1, 1500) n
         CROSS JOIN LATERAL (SELECT feed_id FROM app.subscriptions WHERE tenant_id = u.tenant_id
                             ORDER BY feed_id LIMIT 1) s
         WHERE u.email = $1",
    ] {
        execute(sql, &email).await;
    }

    let reply = owner.get("/api/export").await.expect(StatusCode::OK);
    assert!(
        reply.headers[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment")
    );
    let all = reply.body;
    assert_eq!(all["workspace"]["plan"], "free");
    assert_eq!(all["people"][0]["email"], email);
    assert_eq!(all["people"][0]["second_factor"], true);
    assert_eq!(all["sources"][0]["address"], feed["url"]);
    assert_eq!(all["sources"].as_array().unwrap().len(), 2);
    assert_eq!(all["push"][0]["channel"], "ntfy");
    let mut titles: Vec<_> = all["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["title"].as_str().unwrap())
        .collect();
    titles.sort_unstable();
    titles.dedup();
    assert_eq!(titles.len(), 1500);
    let last = all["audit"].as_array().unwrap().last().unwrap();
    assert_eq!(last["action"], "data.exported");
    let text = all.to_string();
    assert!(!text.contains(secret.as_str().unwrap()));
    for word in ["argon2", "secret\"", "token", "feed-"] {
        assert!(!text.contains(word), "{word}");
    }

    for _ in 0..9 {
        owner.get("/api/export").await.expect(StatusCode::OK);
    }
    owner
        .get("/api/export")
        .await
        .expect_error(StatusCode::TOO_MANY_REQUESTS, "throttled");
}
