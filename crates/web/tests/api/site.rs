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
        ("/assets/pricing.js", "text/javascript", "./prices.js"),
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
    let (mut browser, _) = server.signed_in().await;
    let feed = json!({ "url": format!("https://{}.example.com/", Uuid::new_v4().simple()) });
    browser
        .post("/api/feeds", feed)
        .await
        .expect(StatusCode::CREATED);
    let plan = browser.get("/api/plan").await.expect(StatusCode::OK).body;
    assert_eq!(
        plan,
        json!({
            "name": "free", "fixed": false, "status": "active", "items_kept_until": null,
            "limits": { "sources": 3, "items_per_day": 50, "retention_days": 30, "seats": 1,
                        "own_model": false, "push": ["ntfy"] },
            "usage": { "sources": 1, "sources_suspended": 0, "items_today": 0,
                       "items_left_out_today": 0, "model_calls_today": 0, "seats": 1 },
            "payment": { "known": false, "subscribed": false, "renews_at": null, "ends_at": null,
                         "read_only_at": null, "paused_at": null },
        })
    );
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn the_pricing_page_states_the_limits_that_are_enforced() {
    #[derive(sqlx::FromRow)]
    struct Plan {
        sources: i32,
        items_per_day: i32,
        model_calls: i32,
        retention_days: i32,
        seats: i32,
        own_model: bool,
        push: Vec<String>,
    }
    fn number(value: i32) -> String {
        let digits = value.to_string();
        match digits.split_at_checked(digits.len().saturating_sub(3)) {
            Some((thousands, rest)) if !thousands.is_empty() => format!("{thousands},{rest}"),
            _ => digits,
        }
    }
    let plans: Vec<Plan> = sqlx::query_as(
        "SELECT sources, items_per_day, model_calls, retention_days, seats, own_model, push
         FROM app.plans ORDER BY array_position('{free,pro,team}', name)",
    )
    .fetch_all(&mut connect("postgres").await)
    .await
    .unwrap();
    let server = Server::start().await;
    let (_, _, page) = fetch(&server, "/pricing", None).await;
    let row = |name: &str, cell: &dyn Fn(usize) -> String| {
        let cells = [0, 1, 2].map(cell).join("</td><td>");
        let row = format!("<th scope=\"row\">{name}</th><td>{cells}</td></tr>");
        assert!(page.contains(&row), "the pricing page lacks {row}");
    };
    row("Sources", &|n| number(plans[n].sources));
    row("Items a day", &|n| number(plans[n].items_per_day));
    row("Items are kept", &|n| {
        format!("{} days", plans[n].retention_days)
    });
    row("People", &|n| number(plans[n].seats));
    row("Your own model", &|n| {
        if plans[n].own_model { "yes" } else { "no" }.to_owned()
    });
    row("Push for P1", &|n| plans[n].push.join(", "));
    // The billing page shows one number for both.
    assert!(
        plans
            .iter()
            .all(|plan| plan.items_per_day == plan.model_calls)
    );
}
