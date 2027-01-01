//! Drives the console against real Postgres, as the role it runs as. Run with
//! `scripts/test-db.sh`.
#![allow(clippy::unwrap_used, reason = "integration test")]

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Path, State},
    http::{HeaderMap, Request, StatusCode, header},
    routing::get,
};
use feed_admin::{Console, Jobs, commands, limiter};
use feed_auth::{Auth, password::BreachList, totp};
use feed_billing::Shop;
use feed_common::config::Env;
use feed_crypto::{KeyRing, Purpose, Token};
use feed_db::{TenantTx, keystore};
use feed_testing::{connect, direct, key_ring, migrate, pool};
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, PgPool};
use tower::ServiceExt;
use uuid::Uuid;

const OFFICE: &str = "192.0.2.7";
/// A master key that was in use before the tests' own.
const OLD_KEK: &str = "old:CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=";
const SECRET: &[u8] = b"12345678901234567890";

/// What was asked of Stripe, in order, and whether it refuses.
type Stripe = Arc<Mutex<(Vec<String>, bool)>>;

async fn stripe(log: Stripe) -> Shop {
    type Answer = Result<Json<Value>, StatusCode>;
    async fn customer(
        State(log): State<Stripe>,
        method: axum::http::Method,
        Path(id): Path<String>,
    ) -> Answer {
        let mut log = log.lock().unwrap();
        log.0.push(format!("{method} {id}"));
        if log.1 {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(Json(json!({ "id": id, "deleted": method == "DELETE" })))
    }
    async fn checkouts() -> Json<Value> {
        Json(json!({ "data": [] }))
    }
    let router = Router::new()
        .route("/v1/customers/{id}", get(customer).delete(customer))
        .route("/v1/checkout/sessions", get(checkouts))
        .with_state(log);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await });
    let secret = std::env::temp_dir().join(format!("feed-test-{}", Uuid::new_v4()));
    std::fs::write(&secret, "rk_test").unwrap();
    let secret = secret.to_str().unwrap().to_owned();
    let env = Env::from_fn(move |key| match key {
        "FEED_STRIPE_URL" => Some(url.clone()),
        "FEED_STRIPE_KEY_FILE" | "FEED_STRIPE_WEBHOOK_SECRET_FILE" => Some(secret.clone()),
        "FEED_STRIPE_PRODUCT_PRO" => Some("prod_pro".to_owned()),
        "FEED_STRIPE_PRODUCT_TEAM" => Some("prod_team".to_owned()),
        _ => None,
    });
    Shop::from_env(&env, &"https://feed.test".parse().unwrap())
        .unwrap()
        .unwrap()
}

struct World {
    app: Router,
    pool: PgPool,
    stripe: Stripe,
}

impl World {
    async fn new() -> Self {
        migrate().await;
        // Not through pgBouncer, which does not know this role.
        let pool = direct("feed_superadmin").lazy_pool();
        let log = Stripe::default();
        let console = Console {
            pool: pool.clone(),
            auth: Auth::new(
                pool.clone(),
                key_ring(),
                reqwest::Client::new(),
                BreachList::new("http://unused.test"),
                "https://feed.test".parse().unwrap(),
            )
            .unwrap(),
            ring: Arc::new(
                KeyRing::parse(&SecretString::from(format!(
                    "{}\n{OLD_KEK}",
                    feed_testing::KEK
                )))
                .unwrap(),
            ),
            shop: Some(stripe(log.clone()).await),
            allowed: format!("{OFFICE}, 198.51.100.0/24").parse().unwrap(),
            limiter: limiter(),
            jobs: Jobs::default(),
        };
        Self {
            app: feed_web::app(feed_admin::router(Arc::new(console))),
            pool,
            stripe: log,
        }
    }

    /// Somebody who is signed in, with a second factor.
    async fn visitor(&self, role: &str) -> Visitor {
        let person = tenant(role).await;
        let token = Token::generate();
        sqlx::query(
            "INSERT INTO app.sessions (id, tenant_id, user_id, token_hash, awaiting_totp, user_agent,
                                       ip, expires_at)
             VALUES (gen_random_uuid(), $1, $2, $3, false, 'test', '192.0.2.1', now() + interval '1 day')",
        )
        .bind(person.tenant)
        .bind(person.user)
        .bind(token.hash())
        .execute(&mut connect("postgres").await)
        .await
        .unwrap();
        Visitor {
            app: self.app.clone(),
            person,
            token: token.as_str().to_owned(),
            csrf: "token".to_owned(),
            opened: Mutex::default(),
            ip: OFFICE.to_owned(),
        }
    }

    async fn operator(&self) -> Visitor {
        let visitor = self.visitor("superadmin").await;
        visitor.open(0).await.expect(StatusCode::NO_CONTENT);
        visitor
    }
}

struct Person {
    tenant: Uuid,
    user: Uuid,
    email: String,
}

/// A tenant with one user, who has a second factor.
async fn tenant(role: &str) -> Person {
    let (tenant, user) = (Uuid::new_v4(), Uuid::new_v4());
    let email = format!("{}@example.com", user.simple());
    for sql in [
        "INSERT INTO app.tenants (id, slug, name) VALUES ($1, 't-' || $1::uuid, 'x')".to_owned(),
        format!(
            "INSERT INTO app.users (id, tenant_id, email, role, verified_at)
             VALUES ('{user}', $1, '{email}', '{role}', now())"
        ),
    ] {
        sqlx::query(AssertSqlSafe(sql))
            .bind(tenant)
            .execute(&mut connect("postgres").await)
            .await
            .unwrap();
    }
    let web = pool("feed_web").await;
    let mut tx = TenantTx::begin(&web, tenant).await.unwrap();
    keystore::create(&mut tx, &key_ring()).await.unwrap();
    let sealed = keystore::seal(&mut tx, &key_ring(), Purpose::Totp(user), SECRET)
        .await
        .unwrap();
    sqlx::query("UPDATE app.users SET totp_secret = $1 WHERE id = $2")
        .bind(sealed)
        .bind(user)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    Person {
        tenant,
        user,
        email,
    }
}

struct Visitor {
    app: Router,
    person: Person,
    token: String,
    csrf: String,
    ip: String,
    /// The cookie that came with opening the console.
    opened: Mutex<String>,
}

#[derive(Debug)]
struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    text: String,
}

impl Reply {
    #[track_caller]
    fn expect(self, status: StatusCode) -> Value {
        assert_eq!(self.status, status, "{self:?}");
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }

    #[track_caller]
    fn expect_error(self, status: StatusCode, code: &str) {
        assert_eq!(self.expect(status)["error"], code);
    }
}

impl Visitor {
    async fn send(&self, path: &str, body: Option<Value>) -> Reply {
        let method = if body.is_some() { "POST" } else { "GET" };
        let request = Request::builder()
            .method(method)
            .uri(format!("/admin{path}"))
            .header("x-forwarded-for", &self.ip)
            .header(
                header::COOKIE,
                format!(
                    "__Host-session={}; __Host-csrf=token; {}",
                    self.token,
                    self.opened.lock().unwrap()
                ),
            )
            .header("x-csrf-token", &self.csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.map_or(Body::empty(), |body| Body::from(body.to_string())))
            .unwrap();
        let (parts, body) = self
            .app
            .clone()
            .oneshot(request)
            .await
            .unwrap()
            .into_parts();
        if let Some(cookie) = parts.headers.get(header::SET_COOKIE) {
            let (pair, attributes) = cookie.to_str().unwrap().split_once("; ").unwrap();
            assert_eq!(attributes, "HttpOnly; SameSite=Strict; Secure; Path=/admin");
            pair.clone_into(&mut self.opened.lock().unwrap());
        }
        let body = to_bytes(body, usize::MAX).await.unwrap();
        Reply {
            status: parts.status,
            headers: parts.headers,
            text: String::from_utf8(body.to_vec()).unwrap(),
        }
    }

    async fn get(&self, path: &str) -> Value {
        self.send(&format!("/api{path}"), None)
            .await
            .expect(StatusCode::OK)
    }

    async fn post(&self, path: &str, body: Value) -> Reply {
        self.send(&format!("/api{path}"), Some(body)).await
    }

    /// Gives a code of `later` steps after now.
    async fn open(&self, later: i64) -> Reply {
        let code = totp::code_at(SECRET, totp::current_step() + later);
        self.post("/open", json!({ "code": code })).await
    }

    /// The newest entry of a log, as action, address and details.
    async fn newest(&self, log: Uuid) -> (String, Option<String>, Value) {
        let entry = self.get(&format!("/audit?tenant={log}")).await[0].take();
        let text = |key: &str| entry[key].as_str().map(str::to_owned);
        (
            text("action").unwrap(),
            text("email"),
            entry["details"].clone(),
        )
    }

    /// Checks that the operator's newest entry is by this one.
    async fn expect_entry(&self, action: &str, details: Value) {
        // Other tests write there at the same time.
        let path = format!("/audit?tenant={}&action={action}", Uuid::nil());
        let entries = self.get(&path).await;
        let mine = entries
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["email"] == self.person.email);
        let mine = mine.expect(action);
        assert_eq!(mine["details"], details);
        assert_eq!(
            (&mine["by"], &mine["ip"]),
            (&json!("operator"), &json!(OFFICE))
        );
    }
}

async fn execute(sql: &str, id: Uuid) -> u64 {
    sqlx::query(AssertSqlSafe(sql.to_owned()))
        .bind(id)
        .execute(&mut connect("postgres").await)
        .await
        .unwrap()
        .rows_affected()
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn nobody_gets_in_without_all_that_is_needed() {
    let world = World::new().await;
    // From elsewhere, it looks as if there was nothing, whoever it is.
    let mut admin = world.visitor("superadmin").await;
    for ip in ["192.0.2.8", "203.0.113.9", "2001:db8::1", "junk"] {
        ip.clone_into(&mut admin.ip);
        for path in ["", "/tenants", "/admin.js", "/api/state", "/api/tenants"] {
            let reply = admin.send(path, None).await;
            assert!(reply.headers.contains_key(header::CONTENT_SECURITY_POLICY));
            assert!(reply.text.contains("There is no such page"), "{path}");
            reply.expect(StatusCode::NOT_FOUND);
        }
        admin.open(0).await.expect(StatusCode::NOT_FOUND);
    }
    // An address that the client made up does not help.
    format!("{OFFICE}, 203.0.113.9").clone_into(&mut admin.ip);
    admin.send("", None).await.expect(StatusCode::NOT_FOUND);
    OFFICE.clone_into(&mut admin.ip);
    admin.send("", None).await.expect(StatusCode::OK);

    let paths = [
        "/overview",
        "/tenants",
        "/feeds",
        "/parked",
        "/audit",
        "/audit/check",
        "/keys",
    ];
    let mut nobody = world.visitor("owner").await;
    for path in ["/state"].iter().chain(&paths) {
        let reply = nobody.send(&format!("/api{path}"), None).await;
        reply.expect_error(StatusCode::NOT_FOUND, "not_found");
    }
    nobody
        .open(0)
        .await
        .expect_error(StatusCode::NOT_FOUND, "not_found");
    "unknown".clone_into(&mut nobody.token);
    let reply = nobody.send("/api/state", None).await;
    reply.expect_error(StatusCode::UNAUTHORIZED, "not_signed_in");

    // A session is not enough: it takes a code, and that once an hour.
    assert_eq!(admin.get("/state").await["open_until"], Value::Null);
    let id = admin.person.tenant;
    for path in paths {
        let reply = admin.send(&format!("/api{path}"), None).await;
        reply.expect_error(StatusCode::FORBIDDEN, "locked");
    }
    for (path, body) in [
        (format!("/tenants/{id}/plan"), json!({ "plan": "team" })),
        (format!("/tenants/{id}/rotate-key"), json!({})),
        (format!("/tenants/{id}/delete"), json!({ "owner": "x" })),
        (format!("/feeds/{id}/take-down"), json!({ "reason": "x" })),
        (format!("/feeds/{id}/restore"), json!({})),
        ("/parked/retry".to_owned(), json!(null)),
        ("/audit/check".to_owned(), json!({})),
        ("/keys/rewrap".to_owned(), json!({})),
    ] {
        let reply = admin.post(&path, body).await;
        reply.expect_error(StatusCode::FORBIDDEN, "locked");
    }
    let wrong = admin.post("/open", json!({ "code": "000000" })).await;
    wrong.expect_error(StatusCode::BAD_REQUEST, "invalid_code");
    admin.open(0).await.expect(StatusCode::NO_CONTENT);
    let again = admin.open(0).await;
    again.expect_error(StatusCode::BAD_REQUEST, "invalid_code");
    for path in paths {
        admin.get(path).await;
    }
    "other".clone_into(&mut admin.csrf);
    let forged = admin.post("/keys/rewrap", json!({})).await;
    forged.expect_error(StatusCode::FORBIDDEN, "csrf");
    "token".clone_into(&mut admin.csrf);
    admin.expect_entry("console.opened", json!({})).await;
    admin.expect_entry("console.code_rejected", json!({})).await;
    let closed = "UPDATE app.admin_access SET expires_at = now() WHERE tenant_id = $1";
    assert_eq!(execute(closed, id).await, 1);
    let reply = admin.send("/api/keys", None).await;
    reply.expect_error(StatusCode::FORBIDDEN, "locked");
    admin.open(1).await.expect(StatusCode::NO_CONTENT);
    admin.get("/keys").await;
    admin
        .post("/close", json!({}))
        .await
        .expect(StatusCode::NO_CONTENT);
    let reply = admin.send("/api/keys", None).await;
    reply.expect_error(StatusCode::FORBIDDEN, "locked");

    for (change, status, code) in [
        (
            "UPDATE app.users SET totp_secret = NULL WHERE tenant_id = $1",
            StatusCode::FORBIDDEN,
            "totp_enrolment_required",
        ),
        (
            "UPDATE app.sessions SET awaiting_totp = true WHERE tenant_id = $1",
            StatusCode::UNAUTHORIZED,
            "not_signed_in",
        ),
    ] {
        execute(change, id).await;
        admin
            .send("/api/state", None)
            .await
            .expect_error(status, code);
    }
}

/// The web process sees the session of everybody, also of a superadmin.
#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_stolen_session_does_not_open_the_console() {
    let world = World::new().await;
    let admin = world.operator().await;
    let cookie = std::mem::take(&mut *admin.opened.lock().unwrap());
    for wrong in ["", "__Secure-console=made-up"] {
        wrong.clone_into(&mut admin.opened.lock().unwrap());
        assert_eq!(admin.get("/state").await["open_until"], Value::Null);
        let reply = admin.send("/api/tenants", None).await;
        reply.expect_error(StatusCode::FORBIDDEN, "locked");
    }
    *admin.opened.lock().unwrap() = cookie;
    admin.get("/tenants").await;
    // It is over as soon as its owner locks it.
    admin
        .post("/close", json!({}))
        .await
        .expect(StatusCode::NO_CONTENT);
    admin
        .send("/api/tenants", None)
        .await
        .expect_error(StatusCode::FORBIDDEN, "locked");
}

/// Or whoever runs the web process could run scripts in the console.
#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn the_console_serves_all_that_it_runs() {
    let world = World::new().await;
    let admin = world.visitor("superadmin").await;
    let mut seen = vec![String::new()];
    let mut next = 0;
    while let Some(path) = seen.get(next).cloned() {
        next += 1;
        let reply = admin.send(&path, None).await;
        assert_eq!(reply.status, StatusCode::OK, "{path}");
        let base = url::Url::parse(&format!("https://feed.test/admin{path}")).unwrap();
        for quoted in reply.text.split('"') {
            if quoted.contains(['\n', ' ', '$', '{'])
                || ![".js", ".css"].iter().any(|end| quoted.ends_with(end))
            {
                continue;
            }
            let target = base.join(quoted).unwrap();
            let path = target.path().strip_prefix("/admin").unwrap_or_else(|| {
                panic!("{path} uses {target}, which the web process serves");
            });
            if !seen.iter().any(|known| known == path) {
                seen.push(path.to_owned());
            }
        }
    }
    assert!(seen.len() >= 6, "{seen:?}");
    let reply = admin.send("/assets/main.js", None).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn the_console_has_a_limit_of_its_own() {
    let world = World::new().await;
    let mut admin = world.visitor("superadmin").await;
    "198.51.100.1".clone_into(&mut admin.ip);
    for _ in 0..120 {
        admin.send("/admin.js", None).await.expect(StatusCode::OK);
    }
    let reply = admin.send("/admin.js", None).await;
    assert!(reply.headers.contains_key(header::RETRY_AFTER));
    reply.expect_error(StatusCode::TOO_MANY_REQUESTS, "throttled");
    "198.51.100.2".clone_into(&mut admin.ip);
    admin.send("/admin.js", None).await.expect(StatusCode::OK);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn tenants_can_be_found_and_get_plans_and_keys() {
    let world = World::new().await;
    let admin = world.operator().await;
    let (one, other) = (tenant("owner").await, tenant("owner").await);
    let search = async |q: &str| {
        let found = admin.get(&format!("/tenants?q={q}")).await;
        found
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["id"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let id = one.tenant.to_string();
    assert_eq!(search(&one.email.to_uppercase()).await, [id.as_str()]);
    assert_eq!(search(&id).await, [id.as_str()]);
    assert_eq!(search("nobody@nowhere").await, Vec::<String>::new());
    let found = admin.get(&format!("/tenants?after={id}")).await;
    assert!(!found.to_string().contains(&id) && !found.to_string().contains(&other.email));

    let path = format!("/tenants/{id}");
    let detail = admin.get(&path).await;
    assert_eq!(
        (&detail["owner"], &detail["plan"]),
        (&json!(one.email), &json!("free"))
    );
    // Only theirs, though this role could read everybody's.
    assert_eq!(detail["members"].as_array().unwrap().len(), 1);
    assert_eq!(
        (&detail["people"], &detail["key_version"]),
        (&json!(1), &json!(1))
    );

    admin
        .post(&format!("{path}/plan"), json!({ "plan": "team" }))
        .await
        .expect(StatusCode::NO_CONTENT);
    let detail = admin.get(&path).await;
    assert_eq!(
        (&detail["plan"], &detail["plan_fixed"]),
        (&json!("team"), &json!(true))
    );
    // The tenant sees what happened, but not who it was.
    let entry = admin.newest(one.tenant).await;
    assert_eq!(
        entry,
        (
            "plan.changed".to_owned(),
            None,
            json!({ "from": "free", "to": "team" })
        )
    );
    admin
        .expect_entry("tenant.plan_set", json!({ "tenant": id, "plan": "team" }))
        .await;
    admin
        .post(&format!("{path}/plan"), json!({ "plan": null }))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(admin.get(&path).await["plan"], "free");
    let wrong = admin
        .post(&format!("{path}/plan"), json!({ "plan": "gold" }))
        .await;
    wrong.expect_error(StatusCode::UNPROCESSABLE_ENTITY, "plan");

    admin
        .post(&format!("{path}/rotate-key"), json!({}))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(admin.get(&path).await["key_version"], 2);
    assert_eq!(admin.newest(one.tenant).await.0, "key.rotated");
    let web = pool("feed_web").await;
    for person in [&one, &other] {
        let mut tx = TenantTx::begin(&web, person.tenant).await.unwrap();
        let sealed: Vec<u8> = sqlx::query_scalar("SELECT totp_secret FROM app.users")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        let secret =
            keystore::open(&mut tx, &key_ring(), Purpose::Totp(person.user), &sealed).await;
        assert_eq!(secret.unwrap().as_slice(), SECRET);
    }

    let nobody = format!("/tenants/{}", Uuid::new_v4());
    for (path, body) in [
        ("plan", json!({ "plan": "pro" })),
        ("rotate-key", json!({})),
        ("delete", json!({ "owner": "x" })),
    ] {
        let reply = admin.post(&format!("{nobody}/{path}"), body).await;
        reply.expect_error(StatusCode::NOT_FOUND, "not_found");
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn deleting_a_tenant_ends_what_they_pay_for() {
    let world = World::new().await;
    let admin = world.operator().await;
    let one = tenant("owner").await;
    let customer = format!("cus_{}", one.tenant.simple());
    let sql = format!("UPDATE app.tenants SET stripe_customer_id = '{customer}' WHERE id = $1");
    execute(&sql, one.tenant).await;
    let path = format!("/tenants/{}/delete", one.tenant);
    let delete = async |owner: &str| admin.post(&path, json!({ "owner": owner })).await;

    delete("")
        .await
        .expect_error(StatusCode::UNPROCESSABLE_ENTITY, "confirmation");
    world.stripe.lock().unwrap().1 = true;
    delete(&one.email)
        .await
        .expect_error(StatusCode::BAD_GATEWAY, "billing_unavailable");
    let detail = admin.get(&format!("/tenants/{}", one.tenant)).await;
    assert_eq!(
        (&detail["people"], &detail["key_version"]),
        (&json!(1), &json!(1))
    );

    world.stripe.lock().unwrap().1 = false;
    delete(&format!(" {} ", one.email.to_uppercase()))
        .await
        .expect(StatusCode::NO_CONTENT);
    let asked = world.stripe.lock().unwrap().0.clone();
    assert_eq!(asked.last().unwrap(), &format!("DELETE {customer}"));
    delete(&one.email)
        .await
        .expect_error(StatusCode::NOT_FOUND, "not_found");
    assert_eq!(
        admin.get(&format!("/tenants?q={}", one.tenant)).await,
        json!([])
    );
    for table in ["app.users", "keystore.tenant_keys"] {
        assert_eq!(
            execute(
                &format!("SELECT FROM {table} WHERE tenant_id = $1"),
                one.tenant
            )
            .await,
            0
        );
    }
    // The operator's log keeps how theirs ended.
    let entries = admin
        .get(&format!(
            "/audit?tenant={}&action=tenant.deleted",
            Uuid::nil()
        ))
        .await;
    let entry = entries
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["details"]["tenant"] == json!(one.tenant))
        .unwrap();
    assert_eq!(entry["details"]["log_ended_with"], Value::Null);
    assert_eq!(entry["email"], admin.person.email);
    assert!(!entry.to_string().contains(&one.email));

    let own = admin
        .post(
            &format!("/tenants/{}/delete", admin.person.tenant),
            json!({ "owner": admin.person.email }),
        )
        .await;
    own.expect_error(StatusCode::CONFLICT, "has_superadmin");
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn feeds_are_taken_down_and_restored() {
    let world = World::new().await;
    let admin = world.operator().await;
    let (feed, one) = (Uuid::new_v4(), tenant("owner").await);
    execute(
        "INSERT INTO app.feeds (id, url, adapter, host, title, last_success_at)
         VALUES ($1, 'https://x.test/' || $1::uuid, 'rss', 'x.test', 'Some Title', now())",
        feed,
    )
    .await;
    let find = async |query: &str| admin.get(&format!("/feeds?q={feed}{query}")).await;
    let state = async || find("").await[0]["state"].as_str().unwrap().to_owned();
    assert_eq!(state().await, "unused");
    let sql = format!("INSERT INTO app.subscriptions (tenant_id, feed_id) VALUES ($1, '{feed}')");
    execute(&sql, one.tenant).await;
    assert_eq!(state().await, "healthy");
    assert_eq!(find("&state=down").await, json!([]));
    assert_eq!(find("&state=healthy").await[0]["subscribers"], 1);
    assert!(
        admin.get("/overview").await["feeds"]["healthy"]
            .as_i64()
            .unwrap()
            >= 1
    );

    let path = format!("/feeds/{feed}");
    let down = async |reason: &str| {
        admin
            .post(&format!("{path}/take-down"), json!({ "reason": reason }))
            .await
    };
    for reason in [" ", &"x".repeat(501)] {
        down(reason)
            .await
            .expect_error(StatusCode::UNPROCESSABLE_ENTITY, "reason");
    }
    down(" A notice. ").await.expect(StatusCode::NO_CONTENT);
    down("Again")
        .await
        .expect_error(StatusCode::NOT_FOUND, "not_found");
    assert_eq!(
        find("&state=taken_down").await[0]["takedown_reason"],
        "A notice."
    );
    admin
        .expect_entry(
            "feed.taken_down",
            json!({ "feed": feed, "reason": "A notice." }),
        )
        .await;
    let restore = async || admin.post(&format!("{path}/restore"), json!({})).await;
    restore().await.expect(StatusCode::NO_CONTENT);
    restore()
        .await
        .expect_error(StatusCode::NOT_FOUND, "not_found");
    assert_eq!(state().await, "pending");
    admin
        .expect_entry("feed.restored", json!({ "feed": feed }))
        .await;
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn parked_items_are_tried_again() {
    let world = World::new().await;
    let admin = world.operator().await;
    let (one, own) = (tenant("owner").await, tenant("owner").await);
    let (feed, item) = (Uuid::new_v4(), Uuid::new_v4());
    execute("INSERT INTO app.feeds (id, url, adapter, host) VALUES ($1, 'https://y.test/' || $1::uuid, 'rss', 'y.test')", feed).await;
    execute("INSERT INTO app.items (id, title, body_clean, content_hash) VALUES ($1, 'Parked', '', sha256($1::text::bytea))", item).await;
    for (person, own_model) in [(&one, false), (&own, true)] {
        let sql = format!(
            "INSERT INTO app.tenant_items (tenant_id, item_id, feed_id, state, priority, score, own_model)
             VALUES ($1, '{item}', '{feed}', 'failed', 3, 50, {own_model})"
        );
        execute(&sql, person.tenant).await;
    }
    for owner in [Uuid::nil(), own.tenant] {
        let sql = format!(
            "INSERT INTO app.failed_classification (item_id, tenant_id, attempts, error, failed_at)
             VALUES ($1, '{owner}', 3, 'not_json', now() + interval '1 hour')"
        );
        execute(&sql, item).await;
    }
    let states = async || {
        let found: Vec<String> = sqlx::query_scalar(
            "SELECT state FROM app.tenant_items WHERE item_id = $1 ORDER BY own_model",
        )
        .bind(item)
        .fetch_all(&mut connect("postgres").await)
        .await
        .unwrap();
        found
    };
    let listed = admin.get("/parked").await;
    assert_eq!(listed[0]["title"], "Parked");

    let which = json!({ "item_id": item, "tenant_id": Uuid::nil() });
    let reply = admin.post("/parked/retry", which.clone()).await;
    assert_eq!(reply.expect(StatusCode::OK)["count"], 1);
    assert_eq!(states().await, ["waiting", "failed"]);
    admin
        .expect_entry(
            "classification.retried",
            json!({ "count": 1, "item": item }),
        )
        .await;
    admin
        .post("/parked/retry", which)
        .await
        .expect_error(StatusCode::NOT_FOUND, "not_found");
    let reply = admin.post("/parked/retry", json!(null)).await;
    assert!(reply.expect(StatusCode::OK)["count"].as_i64().unwrap() >= 1);
    assert_eq!(states().await, ["waiting", "waiting"]);
    assert_eq!(
        execute(
            "SELECT FROM app.classification_jobs WHERE item_id = $1",
            item
        )
        .await,
        2
    );
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn the_log_goes_on_page_by_page() {
    let world = World::new().await;
    let admin = world.operator().await;
    let one = tenant("owner").await;
    for plan in ["pro", "team", "free"] {
        let body = json!({ "plan": plan });
        admin
            .post(&format!("/tenants/{}/plan", one.tenant), body)
            .await
            .expect(StatusCode::NO_CONTENT);
    }
    let path = format!(
        "/audit?tenant={0}&before_tenant={0}&before_seq=3",
        one.tenant
    );
    let seqs: Vec<_> = admin
        .get(&path)
        .await
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["seq"].clone())
        .collect();
    assert_eq!(seqs, [2, 1]);
    // Looking leaves a trace, too, in the operator's log.
    let whom = json!({ "tenant": one.tenant });
    admin.get(&format!("/tenants/{}", one.tenant)).await;
    admin.expect_entry("tenant.viewed", whom.clone()).await;
    admin.get(&format!("/audit?tenant={}", one.tenant)).await;
    admin.expect_entry("log.viewed", whom).await;
    // Everybody's, newest first, goes on where a page ends.
    let first = admin.get("/audit").await;
    let first = first.as_array().unwrap();
    let last = first.last().unwrap();
    let next = admin
        .get(&format!(
            "/audit?before_tenant={}&before_seq={}",
            last["tenant_id"].as_str().unwrap(),
            last["seq"]
        ))
        .await;
    for entry in next.as_array().unwrap() {
        assert!(!first.contains(entry));
        assert!(entry["at"].as_str() <= last["at"].as_str());
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn jobs_find_what_was_changed_and_report_back() {
    let world = World::new().await;
    let admin = world.operator().await;
    let one = tenant("owner").await;
    for plan in ["pro", "team", "free"] {
        let path = format!("/tenants/{}/plan", one.tenant);
        let set = admin.post(&path, json!({ "plan": plan })).await;
        set.expect(StatusCode::NO_CONTENT);
    }
    let finished = async |path: &str, pick: fn(Value) -> Value| {
        for _ in 0..100 {
            let job = pick(admin.get(path).await);
            if job["running"] == false && !job["ended_at"].is_null() {
                return job["result"].clone();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{path} does not end");
    };
    // Other tests leave broken chains behind, so only this one counts.
    let broken = async || {
        let started = admin.post("/audit/check", json!({})).await;
        started.expect(StatusCode::ACCEPTED);
        let result = finished("/audit/check", |job| job).await;
        assert!(result["entries"].as_i64().unwrap() > 3);
        let breaks = result["breaks"].as_array().unwrap();
        let mine = breaks
            .iter()
            .find(|chain| chain["tenant_id"] == json!(one.tenant));
        mine.map(|chain| chain["seq"].clone())
    };
    assert_eq!(broken().await, None);
    let mut postgres = connect("postgres").await;
    sqlx::query("SET session_replication_role = replica")
        .execute(&mut postgres)
        .await
        .unwrap();
    sqlx::query("UPDATE app.audit_log SET details = '{}' WHERE tenant_id = $1 AND seq = 2")
        .bind(one.tenant)
        .execute(&mut postgres)
        .await
        .unwrap();
    assert_eq!(broken().await, Some(json!(2)));

    // A key that is still under an older master key.
    let (_, old) = KeyRing::parse(&SecretString::from(OLD_KEK))
        .unwrap()
        .generate_dek(one.tenant, 2);
    sqlx::query(
        "INSERT INTO keystore.tenant_keys (tenant_id, version, kek_id, wrapped_dek)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(one.tenant)
    .bind(old.version)
    .bind(old.kek_id)
    .bind(old.bytes)
    .execute(&mut postgres)
    .await
    .unwrap();
    let under = |keys: &Value, kek: &str| {
        let wrappings = keys["wrappings"].as_array().unwrap();
        wrappings.iter().any(|one| one["kek"] == kek)
    };
    let keys = admin.get("/keys").await;
    assert_eq!(
        (&keys["active"], under(&keys, "old")),
        (&json!("test"), true)
    );
    let started = admin.post("/keys/rewrap", json!({})).await;
    started.expect(StatusCode::ACCEPTED);
    let result = finished("/keys", |keys| keys["rewrap"].clone()).await;
    assert_eq!(result, json!({ "count": 1 }));
    assert!(!under(&admin.get("/keys").await, "old"));
    admin
        .expect_entry("keys.rewrapped", json!({ "count": 1, "kek": "test" }))
        .await;
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn the_role_is_given_and_taken_on_the_command_line() {
    let world = World::new().await;
    let one = world.visitor("owner").await;
    let email = &one.person.email;
    let role = async || {
        sqlx::query_scalar::<_, String>("SELECT role FROM app.users WHERE email = $1")
            .bind(email)
            .fetch_one(&world.pool)
            .await
            .unwrap()
    };
    assert!(
        commands::set_superadmin(&world.pool, email, false)
            .await
            .is_err()
    );
    commands::set_superadmin(&world.pool, &email.to_uppercase(), true)
        .await
        .unwrap();
    assert!(
        commands::set_superadmin(&world.pool, email, true)
            .await
            .is_err()
    );
    assert_eq!(role().await, "superadmin");
    let reset = commands::reset_second_factor(&world.pool, email).await;
    assert!(
        reset.is_err(),
        "the password alone would be worth the console"
    );
    let reply = one.send("/api/state", None).await;
    reply.expect_error(StatusCode::UNAUTHORIZED, "not_signed_in");
    commands::set_superadmin(&world.pool, email, false)
        .await
        .unwrap();
    assert_eq!(role().await, "owner");
    assert!(
        commands::set_superadmin(&world.pool, "nobody@example.com", true)
            .await
            .is_err()
    );
    // Without a second factor, the password alone would be worth the console.
    commands::reset_second_factor(&world.pool, email)
        .await
        .unwrap();
    for refused in [
        commands::reset_second_factor(&world.pool, email).await,
        commands::set_superadmin(&world.pool, email, true).await,
    ] {
        assert!(refused.is_err());
    }

    let actions: Vec<(String, Option<Uuid>)> =
        sqlx::query_as("SELECT action, actor FROM app.audit_log WHERE tenant_id = $1 ORDER BY seq")
            .bind(one.person.tenant)
            .fetch_all(&world.pool)
            .await
            .unwrap();
    assert_eq!(
        actions,
        [
            ("superadmin.granted".to_owned(), None),
            ("superadmin.revoked".to_owned(), None),
            ("second_factor.reset".to_owned(), None)
        ]
    );
}
