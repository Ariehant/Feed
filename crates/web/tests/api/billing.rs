//! Ordering, paying late and cancelling. Stripe is played by a local server
//! that remembers customers and their subscriptions; whether the requests are
//! what the real one expects is tested in `crates/billing/src/stripe.rs`.

use std::sync::Mutex as Shared;

use axum::extract::{Query, State};
use feed_billing::Sync;
use hmac::{Hmac, KeyInit, Mac};
use tokio::sync::MutexGuard;

use super::*;

const WEBHOOK_SECRET: &str = "whsec_test";
const PERIOD_END: i64 = 1_900_000_000;
/// The sync works on whoever is due, so these tests take turns.
static TURN: Mutex<()> = Mutex::const_new(());

#[derive(Default)]
struct Account {
    /// By id: the email, or `None` once deleted.
    customers: HashMap<String, Option<String>>,
    /// By customer.
    subscriptions: HashMap<String, Vec<Value>>,
    /// Open order pages, by id: the form that opened them.
    checkouts: HashMap<String, HashMap<String, String>>,
    down: bool,
}

type SharedAccount = Arc<Shared<Account>>;
type Answer = Result<Json<Value>, (StatusCode, Json<Value>)>;

#[derive(Clone)]
pub struct FakeStripe {
    account: SharedAccount,
    env: Arc<HashMap<&'static str, String>>,
}

fn list(data: &[Value]) -> Json<Value> {
    Json(json!({ "object": "list", "data": data }))
}

fn price(id: &str, product: &str, amount: Option<i64>, interval: &str) -> Value {
    json!({ "id": id, "product": product, "currency": "eur", "unit_amount": amount,
            "recurring": { "interval": interval, "interval_count": 1, "usage_type": "licensed" },
            "tax_behavior": "exclusive" })
}

impl FakeStripe {
    #[expect(clippy::too_many_lines, reason = "one handler per path")]
    pub async fn start() -> Self {
        async fn check(
            State(account): State<SharedAccount>,
            request: axum::extract::Request,
            next: axum::middleware::Next,
        ) -> axum::response::Response {
            use axum::response::IntoResponse;
            assert_eq!(request.headers()[header::AUTHORIZATION], "Bearer rk_test");
            assert!(request.headers().contains_key("stripe-version"));
            if account.lock().unwrap().down {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            next.run(request).await
        }
        async fn prices(Query(query): Query<HashMap<String, String>>) -> Json<Value> {
            let product = query["product"].as_str();
            list(&match product {
                "prod_pro" => vec![
                    price("pro_year", product, Some(9000), "year"),
                    price("pro_month", product, Some(900), "month"),
                    price("pro_tiers", product, None, "month"),
                    price("pro_day", product, Some(50), "day"),
                ],
                _ => vec![price("team_month", product, Some(4900), "month")],
            })
        }
        async fn create_customer(
            State(account): State<SharedAccount>,
            Form(form): Form<HashMap<String, String>>,
        ) -> Json<Value> {
            let id = format!("cus_{}", Uuid::new_v4().simple());
            let email = Some(form["email"].clone());
            account.lock().unwrap().customers.insert(id.clone(), email);
            Json(json!({ "id": id, "object": "customer" }))
        }
        async fn customer(State(account): State<SharedAccount>, Path(id): Path<String>) -> Answer {
            match account.lock().unwrap().customers.get(&id) {
                Some(Some(_)) => Ok(Json(json!({ "id": id, "object": "customer" }))),
                Some(None) => Ok(Json(json!({ "id": id, "deleted": true }))),
                None => Err((
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": { "code": "resource_missing", "message": "x" } })),
                )),
            }
        }
        async fn subscriptions(
            State(account): State<SharedAccount>,
            Query(query): Query<HashMap<String, String>>,
        ) -> Json<Value> {
            let found = &account.lock().unwrap().subscriptions;
            list(&found.get(&query["customer"]).cloned().unwrap_or_default())
        }
        async fn open_checkouts(
            State(account): State<SharedAccount>,
            Query(query): Query<HashMap<String, String>>,
        ) -> Json<Value> {
            assert_eq!(query["status"], "open");
            let open = &account.lock().unwrap().checkouts;
            let of_customer = open
                .iter()
                .filter(|(_, form)| form["customer"] == query["customer"]);
            list(
                &of_customer
                    .map(|(id, _)| json!({ "id": id, "url": null }))
                    .collect::<Vec<_>>(),
            )
        }
        async fn checkout(
            State(account): State<SharedAccount>,
            Form(form): Form<HashMap<String, String>>,
        ) -> Json<Value> {
            assert_eq!(form["mode"], "subscription");
            let id = format!("cs_{}", Uuid::new_v4().simple());
            account.lock().unwrap().checkouts.insert(id.clone(), form);
            Json(json!({ "id": id, "url": format!("https://checkout.stripe.test/{id}") }))
        }
        async fn expire(
            State(account): State<SharedAccount>,
            Path(id): Path<String>,
        ) -> Json<Value> {
            account.lock().unwrap().checkouts.remove(&id).unwrap();
            Json(json!({ "id": id, "url": null }))
        }
        async fn portal(Form(form): Form<HashMap<String, String>>) -> Json<Value> {
            assert_eq!(form["return_url"], "https://feed.test/app/billing?changed");
            let url = format!("https://billing.stripe.test/{}", form["customer"]);
            Json(json!({ "id": "bps_1", "url": url }))
        }
        let account = SharedAccount::default();
        let router = Router::new()
            .route("/v1/prices", get(prices))
            .route("/v1/customers", post(create_customer))
            .route("/v1/customers/{id}", get(customer))
            .route("/v1/subscriptions", get(subscriptions))
            .route("/v1/checkout/sessions", get(open_checkouts).post(checkout))
            .route("/v1/checkout/sessions/{id}/expire", post(expire))
            .route("/v1/billing_portal/sessions", post(portal))
            .layer(axum::middleware::from_fn_with_state(account.clone(), check))
            .with_state(account.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await });

        let secret = |content: &str| {
            let file = std::env::temp_dir().join(format!("feed-test-{}", Uuid::new_v4()));
            std::fs::write(&file, content).unwrap();
            file.to_str().unwrap().to_owned()
        };
        let env = HashMap::from([
            ("FEED_STRIPE_URL", url),
            ("FEED_STRIPE_KEY_FILE", secret("rk_test\n")),
            ("FEED_STRIPE_WEBHOOK_SECRET_FILE", secret(WEBHOOK_SECRET)),
            ("FEED_STRIPE_PRODUCT_PRO", "prod_pro".to_owned()),
            ("FEED_STRIPE_PRODUCT_TEAM", "prod_team".to_owned()),
        ]);
        Self {
            account,
            env: Arc::new(env),
        }
    }

    pub fn env(&self) -> Env {
        let env = Arc::clone(&self.env);
        Env::from_fn(move |key| env.get(key).cloned())
    }

    /// Gives a customer exactly these subscriptions, as product and status.
    fn set(&self, customer: &str, subscriptions: &[(&str, &str)]) {
        let subscriptions = subscriptions.iter().map(|(product, status)| {
            json!({ "id": format!("sub_{product}"), "status": status, "cancel_at": null,
                    "cancel_at_period_end": false,
                    "items": { "data": [{ "current_period_end": PERIOD_END,
                                          "price": price("old_price", product, Some(1), "month") }] } })
        });
        let mut account = self.account.lock().unwrap();
        account
            .subscriptions
            .insert(customer.to_owned(), subscriptions.collect());
    }
}

/// Somebody who orders, with everything that takes part.
struct Shopper {
    server: Server,
    browser: Browser,
    email: String,
    sync: Sync,
    _turn: MutexGuard<'static, ()>,
}

impl Shopper {
    async fn new() -> Self {
        let turn = TURN.lock().await;
        // Customers of other tests are unknown to this one's Stripe.
        sqlx::query("UPDATE app.billing SET sync_due_at = 'infinity'")
            .execute(&mut connect("postgres").await)
            .await
            .unwrap();
        let server = Server::start().await;
        let (browser, email) = server.signed_in().await;
        let worker = pool("feed_worker").await;
        let sync = Sync::from_env(&server.stripe.env(), worker).unwrap();
        Self {
            server,
            browser,
            email,
            sync: sync.unwrap(),
            _turn: turn,
        }
    }

    async fn order(&mut self, price: &str) -> Reply {
        let order = json!({ "price": price });
        self.browser.post("/api/billing/checkout", order).await
    }

    async fn customer(&self) -> String {
        sqlx::query_scalar(
            "SELECT stripe_customer_id FROM app.tenants
             WHERE id = (SELECT tenant_id FROM app.users WHERE email = $1)",
        )
        .bind(&self.email)
        .fetch_one(&mut connect("postgres").await)
        .await
        .unwrap()
    }

    /// Changes what Stripe knows, has it say so, and lets the worker look.
    async fn stripe_says(&self, subscriptions: &[(&str, &str)]) {
        let customer = self.customer().await;
        self.server.stripe.set(&customer, subscriptions);
        self.notify(&customer).await;
        self.sync_all().await;
    }

    async fn notify(&self, customer: &str) {
        let event = json!({ "id": "evt_1", "type": "customer.subscription.updated",
                            "data": { "object": { "object": "subscription", "customer": customer } } });
        let status = send_event(&self.server, &event.to_string(), 0, WEBHOOK_SECRET).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }

    async fn sync_all(&self) {
        while self.sync.run_once().await.unwrap() {}
    }

    /// Lets time pass since the payment failed.
    async fn unpaid_for(&self, days: i32) {
        sqlx::query(
            "UPDATE app.billing SET unpaid_since = now() - make_interval(days => $2)
             WHERE tenant_id = (SELECT tenant_id FROM app.users WHERE email = $1)",
        )
        .bind(&self.email)
        .bind(days)
        .execute(&mut connect("postgres").await)
        .await
        .unwrap();
        sqlx::query("SELECT app.update_status(NULL)")
            .execute(&pool("feed_worker").await)
            .await
            .unwrap();
    }

    async fn plan(&mut self) -> Value {
        let reply = self.browser.get("/api/plan").await;
        reply.expect(StatusCode::OK).body
    }

    async fn plan_and_status(&mut self) -> (String, String) {
        let plan = self.plan().await;
        let text = |key: &str| plan[key].as_str().unwrap().to_owned();
        (text("name"), text("status"))
    }
}

async fn send_event(server: &Server, body: &str, age: i64, secret: &str) -> StatusCode {
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let time = i64::try_from(now).unwrap() - age;
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(format!("{time}.{body}").as_bytes());
    let tag = data_encoding::HEXLOWER.encode(&mac.finalize().into_bytes());
    // Neither cookies nor a CSRF token.
    let request = Request::post("/api/stripe/events")
        .header("stripe-signature", format!("t={time},v1={tag}"))
        .body(Body::from(body.to_owned()))
        .unwrap();
    let response = server.app.clone().oneshot(request).await.unwrap();
    response.status()
}

fn pair(plan: &str, status: &str) -> (String, String) {
    (plan.to_owned(), status.to_owned())
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn an_order_changes_the_plan_once_stripe_confirms_it() {
    let mut shopper = Shopper::new().await;
    let prices = shopper.server.browser().await.get("/api/prices").await;
    let prices = prices.expect(StatusCode::OK).body;
    assert_eq!(
        prices[0],
        json!({ "price": "pro_month", "plan": "pro", "amount": 900, "currency": "eur",
                "interval": "month", "interval_count": 1, "plus_tax": true })
    );
    let ids: Vec<_> = prices
        .as_array()
        .unwrap()
        .iter()
        .map(|one| &one["price"])
        .collect();
    assert_eq!(ids, ["pro_month", "pro_year", "team_month"]);

    let refused = shopper.order("pro_tiers").await;
    refused.expect_error(StatusCode::UNPROCESSABLE_ENTITY, "price");
    let nothing = shopper.browser.post("/api/billing/portal", json!({})).await;
    nothing.expect_error(StatusCode::CONFLICT, "never_ordered");

    let reply = shopper.order("pro_year").await.expect(StatusCode::OK);
    let url = reply.body["url"].as_str().unwrap();
    assert!(url.starts_with("https://checkout.stripe.test/cs_"), "{url}");
    // Whoever changes their mind does not leave a second page to pay on.
    shopper.order("team_month").await.expect(StatusCode::OK);
    let customer = shopper.customer().await;
    {
        let account = shopper.server.stripe.account.lock().unwrap();
        assert_eq!(account.customers.len(), 1);
        assert_eq!(account.customers[&customer].as_ref(), Some(&shopper.email));
        assert_eq!(account.checkouts.len(), 1);
        let form = account.checkouts.values().next().unwrap();
        assert_eq!(form["line_items[0][price]"], "team_month");
        assert_eq!(form["success_url"], "https://feed.test/app/billing?ordered");
        assert_eq!(form["cancel_url"], "https://feed.test/app/billing");
    }

    // Coming back from the page proves nothing.
    assert_eq!(shopper.plan_and_status().await, pair("free", "active"));
    shopper.stripe_says(&[("prod_team", "active")]).await;
    let plan = shopper.plan().await;
    assert_eq!(
        (&plan["name"], &plan["limits"]["seats"]),
        (&json!("team"), &json!(10))
    );
    assert_eq!(plan["payment"]["subscribed"], true);
    assert_eq!(plan["payment"]["renews_at"], "2030-03-17T17:46:40Z");

    let twice = shopper.order("pro_month").await;
    twice.expect_error(StatusCode::CONFLICT, "already_paying");
    let portal = shopper.browser.post("/api/billing/portal", json!({})).await;
    let expected = format!("https://billing.stripe.test/{customer}");
    assert_eq!(portal.expect(StatusCode::OK).body["url"], expected);

    shopper.stripe_says(&[("prod_pro", "active")]).await;
    assert_eq!(shopper.plan_and_status().await, pair("pro", "active"));
    shopper.stripe_says(&[]).await;
    assert_eq!(shopper.plan_and_status().await, pair("free", "active"));
    shopper.order("pro_month").await.expect(StatusCode::OK);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn an_unpaid_plan_ends_in_steps_and_payment_restores_it() {
    let mut shopper = Shopper::new().await;
    shopper.order("pro_month").await.expect(StatusCode::OK);
    shopper.stripe_says(&[("prod_pro", "active")]).await;
    let feed = json!({ "url": format!("https://{}.example.com/", Uuid::new_v4().simple()) });
    let added = shopper.browser.post("/api/feeds", feed.clone()).await;
    let path = format!(
        "/api/feeds/{}",
        added.expect(StatusCode::CREATED).body["id"]
            .as_str()
            .unwrap()
    );

    shopper.stripe_says(&[("prod_pro", "past_due")]).await;
    assert_eq!(shopper.plan_and_status().await, pair("pro", "grace"));
    let change = Some(json!({ "allowlisted": true }));
    let reply = shopper
        .browser
        .send(Method::PATCH, &path, change.clone())
        .await;
    reply.expect(StatusCode::NO_CONTENT);
    // Hearing about it again does not start the time over.
    shopper.unpaid_for(6).await;
    shopper.stripe_says(&[("prod_pro", "past_due")]).await;
    assert_eq!(shopper.plan_and_status().await, pair("pro", "grace"));

    shopper.unpaid_for(7).await;
    assert_eq!(shopper.plan_and_status().await, pair("pro", "read_only"));
    let browser = &mut shopper.browser;
    for (method, path, body) in [
        (Method::POST, "/api/feeds", Some(feed)),
        (Method::PATCH, path.as_str(), change.clone()),
        (Method::DELETE, path.as_str(), None),
        (Method::POST, "/api/webhooks", Some(json!({ "name": "x" }))),
        (
            Method::PATCH,
            "/api/items/00000000-0000-0000-0000-000000000000",
            Some(json!({})),
        ),
        (Method::PUT, "/api/policy", Some(json!({ "keywords": [] }))),
        (Method::DELETE, "/api/model", None),
        (
            Method::POST,
            "/api/team/invitations",
            Some(json!({ "email": "a@example.com" })),
        ),
    ] {
        let refused = browser.send(method, path, body).await;
        refused.expect_error(StatusCode::PAYMENT_REQUIRED, "read_only");
    }
    // Reading works, items still arrive, and everybody manages their account.
    for path in [
        "/api/feeds",
        "/api/items",
        "/api/overview",
        "/api/team",
        "/sessions",
    ] {
        browser.get(path).await.expect(StatusCode::OK);
    }
    assert_eq!(
        browser.get("/api/overview").await.body["status"],
        "read_only"
    );
    assert_eq!(browser.get("/api/feeds").await.body[0]["suspended"], false);
    browser
        .post("/totp/setup", json!({ "password": PASSWORD }))
        .await
        .expect(StatusCode::OK);
    browser
        .post("/api/billing/portal", json!({}))
        .await
        .expect(StatusCode::OK);

    shopper.unpaid_for(14).await;
    assert_eq!(shopper.plan_and_status().await, pair("pro", "paused"));
    assert_eq!(
        shopper.browser.get("/api/feeds").await.body[0]["suspended"],
        true
    );

    shopper.stripe_says(&[("prod_pro", "active")]).await;
    assert_eq!(shopper.plan_and_status().await, pair("pro", "active"));
    assert_eq!(
        shopper.browser.get("/api/feeds").await.body[0]["suspended"],
        false
    );
    let reply = shopper.browser.send(Method::PATCH, &path, change).await;
    reply.expect(StatusCode::NO_CONTENT);

    // Giving up on a debt leads to Free, not to a dead end.
    shopper.stripe_says(&[("prod_pro", "unpaid")]).await;
    shopper.unpaid_for(30).await;
    shopper.stripe_says(&[]).await;
    assert_eq!(shopper.plan_and_status().await, pair("free", "active"));
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_change_while_the_worker_is_asking_is_not_lost() {
    let mut shopper = Shopper::new().await;
    shopper.order("pro_month").await.expect(StatusCode::OK);
    let customer = shopper.customer().await;
    let worker = pool("feed_worker").await;
    shopper.notify(&customer).await;
    let lease = Uuid::new_v4();
    let tenant: Uuid =
        sqlx::query_scalar("SELECT tenant FROM app.claim_billing(1, $1, '1 minute')")
            .bind(lease)
            .fetch_one(&worker)
            .await
            .unwrap();
    // Nobody else asks about the same customer meanwhile.
    assert!(!shopper.sync.run_once().await.unwrap());
    let apply = async || -> bool {
        sqlx::query_scalar(
            "SELECT app.apply_billing($1, $2, 'team', 'old', false, NULL, NULL, false)",
        )
        .bind(tenant)
        .bind(lease)
        .fetch_one(&worker)
        .await
        .unwrap()
    };
    // Stripe answered, but before that arrives here it says there is news.
    shopper.stripe_says(&[("prod_pro", "active")]).await;
    assert!(!apply().await);
    assert_eq!(shopper.plan_and_status().await, pair("pro", "active"));
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_lost_message_and_an_outage_only_delay_things() {
    let mut shopper = Shopper::new().await;
    shopper.order("pro_month").await.expect(StatusCode::OK);
    let customer = shopper.customer().await;
    shopper
        .server
        .stripe
        .set(&customer, &[("prod_pro", "active")]);
    let due = "UPDATE app.billing SET sync_due_at = now() WHERE tenant_id = (SELECT tenant_id FROM app.users WHERE email = $1)";
    execute(due, &shopper.email).await;

    shopper.server.stripe.account.lock().unwrap().down = true;
    shopper.sync.run_once().await.unwrap_err();
    assert_eq!(shopper.plan_and_status().await, pair("free", "active"));
    let failed = shopper.order("pro_month").await;
    failed.expect_error(StatusCode::BAD_GATEWAY, "billing_unavailable");
    shopper.server.stripe.account.lock().unwrap().down = false;
    execute(due, &shopper.email).await;
    shopper.sync_all().await;
    assert_eq!(shopper.plan_and_status().await, pair("pro", "active"));

    // Deleted in the dashboard. The tenant can become a customer again.
    let stripe = shopper.server.stripe.account.clone();
    stripe
        .lock()
        .unwrap()
        .customers
        .insert(customer.clone(), None);
    shopper.notify(&customer).await;
    shopper.sync_all().await;
    assert_eq!(shopper.plan_and_status().await, pair("free", "active"));
    shopper.order("pro_month").await.expect(StatusCode::OK);
    assert_ne!(shopper.customer().await, customer);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_plan_set_by_the_operator_stays_whatever_is_paid() {
    let mut shopper = Shopper::new().await;
    shopper.order("pro_month").await.expect(StatusCode::OK);
    shopper.stripe_says(&[("prod_pro", "active")]).await;
    assert_eq!(shopper.plan_and_status().await, pair("pro", "active"));
    let email = shopper.email.clone();
    let set = async |plan: Option<&str>| {
        let done: bool = sqlx::query_scalar(
            "SELECT app.set_plan((SELECT tenant_id FROM app.users WHERE email = $1), $2)",
        )
        .bind(&email)
        .bind(plan)
        .fetch_one(&mut connect("feed_superadmin").await)
        .await
        .unwrap();
        assert!(done);
    };
    set(Some("team")).await;
    for subscriptions in [
        &[("prod_pro", "active")][..],
        &[("prod_pro", "past_due")],
        &[],
    ] {
        shopper.stripe_says(subscriptions).await;
        if subscriptions
            .iter()
            .any(|(_, status)| *status == "past_due")
        {
            shopper.unpaid_for(20).await;
        }
        assert_eq!(shopper.plan_and_status().await, pair("team", "active"));
    }
    assert_eq!(shopper.plan().await["fixed"], true);
    shopper
        .order("pro_month")
        .await
        .expect_error(StatusCode::CONFLICT, "plan_fixed");

    // Back to what is paid for: nothing, and then something.
    set(None).await;
    assert_eq!(shopper.plan_and_status().await, pair("free", "active"));
    set(Some("free")).await;
    shopper.stripe_says(&[("prod_pro", "active")]).await;
    assert_eq!(shopper.plan_and_status().await, pair("free", "active"));
    set(None).await;
    assert_eq!(shopper.plan_and_status().await, pair("pro", "active"));
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn only_stripe_can_say_that_something_changed() {
    let server = Server::start().await;
    let event =
        json!({ "data": { "object": { "object": "subscription", "customer": "cus_nobody" } } });
    let event = event.to_string();
    for (body, age, secret, expected) in [
        (event.as_str(), 0, WEBHOOK_SECRET, StatusCode::NO_CONTENT),
        ("{}", 0, WEBHOOK_SECRET, StatusCode::NO_CONTENT),
        (&event, 0, "whsec_other", StatusCode::UNAUTHORIZED),
        (&event, 600, WEBHOOK_SECRET, StatusCode::UNAUTHORIZED),
    ] {
        assert_eq!(send_event(&server, body, age, secret).await, expected);
    }
    let unsigned = Request::post("/api/stripe/events").body(Body::from(event));
    let reply = server.app.clone().oneshot(unsigned.unwrap()).await.unwrap();
    assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn only_the_owner_orders_and_nobody_without_csrf_token() {
    let mut shopper = Shopper::new().await;
    let mut visitor = shopper.server.browser().await;
    for path in ["/api/billing/checkout", "/api/billing/portal"] {
        let refused = visitor.post(path, json!({ "price": "pro_month" })).await;
        refused.expect_error(StatusCode::UNAUTHORIZED, "not_signed_in");
    }
    let mut forged = shopper.browser.clone();
    forged.csrf.clear();
    let refused = forged.post("/api/billing/portal", json!({})).await;
    refused.expect_error(StatusCode::FORBIDDEN, "csrf");

    execute(
        "UPDATE app.users SET role = 'member' WHERE email = $1",
        &shopper.email,
    )
    .await;
    execute("UPDATE app.tenants SET plan = 'team' WHERE id = (SELECT tenant_id FROM app.users WHERE email = $1)", &shopper.email).await;
    let refused = shopper.order("pro_month").await;
    refused.expect_error(StatusCode::FORBIDDEN, "forbidden");
    assert!(
        shopper
            .server
            .stripe
            .account
            .lock()
            .unwrap()
            .customers
            .is_empty()
    );
}

/// Which of these sources are on and have room.
async fn running(browser: &mut Browser, ids: &[String]) -> Vec<bool> {
    let feeds = browser.get("/api/feeds").await.body;
    let runs = |id: &String| {
        let feed = feeds
            .as_array()
            .unwrap()
            .iter()
            .find(|feed| feed["id"] == **id);
        feed.is_some_and(|feed| feed["enabled"] == true && feed["suspended"] == false)
    };
    ids.iter().map(runs).collect()
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_smaller_plan_runs_the_oldest_sources_until_told_otherwise() {
    let mut shopper = Shopper::new().await;
    shopper.order("pro_month").await.expect(StatusCode::OK);
    shopper.stripe_says(&[("prod_pro", "active")]).await;
    let browser = &mut shopper.browser;
    let mut ids = Vec::new();
    for _ in 0..5 {
        let url = format!("https://{}.example.com/", Uuid::new_v4().simple());
        let added = browser.post("/api/feeds", json!({ "url": url })).await;
        ids.push(
            added.expect(StatusCode::CREATED).body["id"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    shopper.stripe_says(&[]).await;
    let browser = &mut shopper.browser;
    assert_eq!(
        running(browser, &ids).await,
        [true, true, true, false, false]
    );
    assert_eq!(
        browser.get("/api/overview").await.body["sources_suspended"],
        2
    );
    let more = browser.post("/api/webhooks", json!({ "name": "x" })).await;
    more.expect_error(StatusCode::CONFLICT, "too_many_feeds");

    let switch = |on: bool| Some(json!({ "enabled": on }));
    let path = |n: usize| format!("/api/feeds/{}", ids[n]);
    browser
        .send(Method::PATCH, &path(0), switch(false))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(
        running(browser, &ids).await,
        [false, true, true, true, false]
    );
    browser
        .send(Method::DELETE, &path(1), None)
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(
        running(browser, &ids).await,
        [false, false, true, true, true]
    );
    // Switching the oldest on again makes the newest wait.
    browser
        .send(Method::PATCH, &path(0), switch(true))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(
        running(browser, &ids).await,
        [true, false, true, true, false]
    );

    let plan = shopper.plan().await;
    assert_eq!(plan["usage"]["sources_suspended"], 1);
    assert!(plan["items_kept_until"].is_string());
    shopper.stripe_says(&[("prod_pro", "active")]).await;
    assert_eq!(shopper.plan().await["usage"]["sources_suspended"], 0);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn the_last_place_for_a_source_is_given_away_once() {
    let server = Server::start().await;
    let (browser, _) = server.signed_in().await;
    let attempts = (0..8).map(|_| {
        let mut browser = browser.clone();
        tokio::spawn(async move {
            let url = format!("https://{}.example.com/", Uuid::new_v4().simple());
            browser
                .post("/api/feeds", json!({ "url": url }))
                .await
                .status
        })
    });
    let mut added = 0;
    for attempt in attempts.collect::<Vec<_>>() {
        added += i32::from(attempt.await.unwrap() == StatusCode::CREATED);
    }
    assert_eq!(added, 3);
}
