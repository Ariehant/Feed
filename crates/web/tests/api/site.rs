//! The pages themselves. What the app does is tested in a real browser, by
//! `scripts/smoke.sh`.

use super::*;

async fn fetch(server: &Server, path: &str, tag: Option<&str>) -> (StatusCode, HeaderMap, String) {
    let mut request = Request::get(path);
    if let Some(tag) = tag {
        request = request.header(header::IF_NONE_MATCH, tag);
    }
    let request = request.body(Body::empty()).unwrap();
    let response = server.app.clone().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let body = to_bytes(body, usize::MAX).await.unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();
    (parts.status, parts.headers, body)
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn pages_are_served_and_cached_until_they_change() {
    let server = Server::start().await;
    for (path, kind, content) in [
        ("/", "text/html", "/assets/site.css"),
        ("/pricing", "text/html", "25,000"),
        ("/docs", "text/html", "x-hub-signature-256"),
        ("/app", "text/html", "/assets/main.js"),
        ("/app/sources", "text/html", "/assets/main.js"),
        ("/login/totp", "text/html", "/assets/main.js"),
        ("/verify-email", "text/html", "/assets/main.js"),
        ("/accept-invitation", "text/html", "/assets/main.js"),
        ("/assets/main.js", "text/javascript", "import"),
        ("/assets/app.css", "text/css", ":root"),
        ("/robots.txt", "text/plain", "Disallow: /app"),
    ] {
        let (status, headers, body) = fetch(&server, path, None).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        let given = headers[header::CONTENT_TYPE].to_str().unwrap();
        assert!(given.starts_with(kind), "{path}: {given}");
        assert!(body.contains(content), "{path}");
        assert_eq!(headers[header::CACHE_CONTROL], "no-cache");

        // As the browser returns it, once the proxy has compressed the page.
        let tag = headers[header::ETAG].to_str().unwrap();
        let tag = format!("{}-zstd\"", tag.trim_end_matches('"'));
        let (status, _, body) = fetch(&server, path, Some(&tag)).await;
        assert_eq!((status, body.as_str()), (StatusCode::NOT_MODIFIED, ""));
        let (status, ..) = fetch(&server, path, Some("\"other\"")).await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, headers, body) = fetch(&server, "/nothing", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(headers.contains_key(header::CONTENT_SECURITY_POLICY));
    assert!(body.contains("There is no such page"));
    let (status, _, body) = fetch(&server, "/api/nothing", None).await;
    assert_eq!((status, body.as_str()), (StatusCode::NOT_FOUND, ""));
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn the_plan_shows_what_is_used() {
    let server = Server::start().await;
    let (mut browser, email) = server.signed_in().await;
    let feed = json!({ "url": format!("https://{}.example.com/", Uuid::new_v4().simple()) });
    browser
        .post("/api/feeds", feed)
        .await
        .expect(StatusCode::CREATED);
    let plan = browser.get("/api/plan").await.expect(StatusCode::OK).body;
    assert_eq!(
        plan,
        json!({
            "name": "free", "status": "active",
            "limits": { "sources": 3, "items_per_day": 50, "retention_days": 30, "seats": 1,
                        "own_model": false, "push": ["ntfy"] },
            "usage": { "sources": 1, "items_today": 0, "model_calls_today": 0, "seats": 1 },
        })
    );
    // The numbers that the database enforces are the same.
    for (name, calls, seats) in [("free", 50, 1), ("pro", 5000, 1), ("team", 25000, 10)] {
        let same: bool =
            sqlx::query_scalar("SELECT app.model_quota($1) = $2 AND app.seat_limit($1) = $3")
                .bind(name)
                .bind(calls)
                .bind(seats)
                .fetch_one(&mut connect("postgres").await)
                .await
                .unwrap();
        assert!(same, "{name}");
        sqlx::query("UPDATE app.tenants SET plan = $2 WHERE id = (SELECT tenant_id FROM app.users WHERE email = $1)")
            .bind(&email)
            .bind(name)
            .execute(&mut connect("postgres").await)
            .await
            .unwrap();
        let limits = browser.get("/api/plan").await.body["limits"].take();
        assert_eq!(limits["items_per_day"], calls);
        assert_eq!(limits["seats"], seats);
    }
}
