//! Drives the HTTP API against real Postgres and pgBouncer, with the breach
//! list and OAuth providers played by a local server. Run with
//! `scripts/test-db.sh`.
#![allow(clippy::unwrap_used, reason = "integration test")]

mod audit;
mod billing;
mod feeds;
mod push;
mod settings;
mod site;
mod start;
mod team;
mod triage;

use std::{
    collections::HashMap,
    sync::{Arc, LazyLock},
    time::Duration,
};

use axum::{
    Form, Json, Router,
    body::{Body, to_bytes},
    extract::Path,
    http::{HeaderMap, Method, Request, StatusCode, header},
    routing::{get, post},
};
use data_encoding::BASE32_NOPAD;
use feed_auth::{
    Auth,
    oauth::{Provider, ProviderKind},
    password::BreachList,
    totp,
};
use feed_billing::Shop;
use feed_common::config::Env;
use feed_mail::Email;
use feed_push::NtfyServer;
use feed_search::Search;
use feed_testing::{connect, key_ring, pool, search_env};
use feed_web::AppState;
use futures_util::{StreamExt, stream};
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tower::ServiceExt;
use uuid::Uuid;

const PASSWORD: &str = "a perfectly fine passphrase";
const NEW_PASSWORD: &str = "another perfectly fine one";
/// SHA-1 is 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8 for "password"; repeated
/// to satisfy the length rule, so that only the breach list can object.
const BREACHED: &str = "passwordpassword";

// ------------------------------------------------------------ test harness ----

/// Plays the breach list, GitHub and Google. An OAuth `code` is a JSON document
/// with the profile to return, so each test can choose its own.
async fn mock_server() -> String {
    async fn range(Path(prefix): Path<String>) -> String {
        use sha1::{Digest, Sha1};
        let digest = data_encoding::HEXUPPER.encode(&Sha1::digest(BREACHED));
        if digest.starts_with(&prefix) {
            format!("0000:0\r\n{}:42\r\n", &digest[5..])
        } else {
            "0000:0\r\n".to_owned()
        }
    }
    async fn token(Form(form): Form<HashMap<String, String>>) -> Result<Json<Value>, StatusCode> {
        let complete = form["client_secret"] == "client-secret"
            && form["grant_type"] == "authorization_code"
            && form["code_verifier"].len() == 43
            && form["redirect_uri"].starts_with("https://feed.test/api/auth/oauth/");
        complete
            .then(|| Json(json!({ "access_token": form["code"] })))
            .ok_or(StatusCode::BAD_REQUEST)
    }
    fn profile(headers: &HeaderMap) -> Value {
        let value = headers[header::AUTHORIZATION].to_str().unwrap();
        serde_json::from_str(value.strip_prefix("Bearer ").unwrap()).unwrap()
    }
    async fn whole(headers: HeaderMap) -> Json<Value> {
        Json(profile(&headers))
    }
    async fn emails(headers: HeaderMap) -> Json<Value> {
        Json(profile(&headers)["emails"].clone())
    }
    let router = Router::new()
        .route("/range/{prefix}", get(range))
        .route("/token", post(token))
        .route("/user", get(whole))
        .route("/user/emails", get(emails));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await });
    url
}

struct Server {
    app: Router,
    /// The other end of `AppState::shop`.
    stripe: billing::FakeStripe,
}

impl Server {
    async fn start() -> Self {
        Self::with_search(&search_env()).await
    }

    async fn with_search(search: &Env) -> Self {
        let mock = mock_server().await;
        let stripe = billing::FakeStripe::start().await;
        let public_url = "https://feed.test".parse().unwrap();
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let provider = |kind, profile_path: &str| Provider {
            kind,
            client_id: "client-id".to_owned(),
            client_secret: SecretString::from("client-secret"),
            authorize_url: "https://provider.test/authorize".to_owned(),
            token_url: format!("{mock}/token"),
            profile_url: format!("{mock}{profile_path}"),
        };
        let state = AppState {
            auth: Auth::new(
                pool("feed_web").await,
                key_ring(),
                http,
                BreachList::new(&mock),
                "https://feed.test".parse().unwrap(),
            )
            .unwrap(),
            providers: vec![
                provider(ProviderKind::GitHub, ""),
                provider(ProviderKind::Google, "/user"),
            ],
            pool: pool("feed_web").await,
            ring: key_ring(),
            search: Search::from_env(search).unwrap(),
            ntfy: NtfyServer::from_env(&Env::from_fn(|_| None)).unwrap(),
            shop: Shop::from_env(&stripe.env(), &public_url).unwrap(),
            limits: feed_web::limit::Limits::default(),
        };
        let contact = Env::from_fn(|key| {
            (key == "FEED_SECURITY_CONTACT").then(|| "mailto:security@feed.test".to_owned())
        });
        let legal = feed_web::Legal::from_env(&contact, &public_url).unwrap();
        Self {
            stripe,
            app: feed_web::app(feed_web::api(Arc::new(state)).merge(feed_web::site(legal))),
        }
    }

    async fn browser(&self) -> Browser {
        let id = Uuid::new_v4().as_u128();
        let mut browser = Browser {
            app: self.app.clone(),
            cookies: HashMap::new(),
            csrf: String::new(),
            // Its own address, so tests do not share rate limits.
            ip: std::net::Ipv6Addr::from_bits(id).to_string(),
        };
        let reply = browser.get("/csrf").await;
        reply.body["token"]
            .as_str()
            .unwrap()
            .clone_into(&mut browser.csrf);
        browser
    }

    /// A browser signed in to a new account.
    async fn signed_in(&self) -> (Browser, String) {
        let email = new_email();
        let mut browser = self.browser().await;
        browser.create_account(&email).await;
        (browser, email)
    }
}

#[derive(Clone)]
struct Browser {
    app: Router,
    cookies: HashMap<String, String>,
    csrf: String,
    ip: String,
}

#[derive(Debug)]
struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Reply {
    #[track_caller]
    fn expect(self, status: StatusCode) -> Self {
        assert_eq!(self.status, status, "{self:?}");
        self
    }

    #[track_caller]
    fn expect_error(self, status: StatusCode, code: &str) {
        assert_eq!(self.body["error"], code, "{self:?}");
        assert_eq!(self.status, status, "{self:?}");
    }

    fn location(&self) -> &str {
        self.headers[header::LOCATION].to_str().unwrap()
    }
}

impl Browser {
    async fn send(&mut self, method: Method, path: &str, body: Option<Value>) -> Reply {
        let cookies: Vec<String> = self
            .cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        let request = Request::builder()
            .method(method)
            .uri(if path.starts_with("/api/") {
                path.to_owned()
            } else {
                format!("/api/auth{path}")
            })
            .header(header::COOKIE, cookies.join("; "))
            .header(header::USER_AGENT, "test browser")
            .header("x-forwarded-for", format!("203.0.113.1, {}", self.ip))
            .header("x-csrf-token", &self.csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.map_or(Body::empty(), |body| Body::from(body.to_string())))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        for value in response.headers().get_all(header::SET_COOKIE) {
            let (pair, attributes) = value.to_str().unwrap().split_once("; ").unwrap();
            for required in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/"] {
                assert!(attributes.contains(required), "{value:?}");
            }
            let (name, value) = pair.split_once('=').unwrap();
            assert!(name.starts_with("__Host-"));
            if attributes.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }
        let (parts, body) = response.into_parts();
        let bytes = to_bytes(body, usize::MAX).await.unwrap();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }

    async fn get(&mut self, path: &str) -> Reply {
        self.send(Method::GET, path, None).await
    }

    async fn post(&mut self, path: &str, body: Value) -> Reply {
        self.send(Method::POST, path, Some(body)).await
    }

    async fn sign_up(&mut self, email: &str, password: &str) -> Reply {
        self.post("/signup", json!({ "email": email, "password": password }))
            .await
    }

    async fn login(&mut self, email: &str, password: &str) -> Reply {
        self.post("/login", json!({ "email": email, "password": password }))
            .await
    }

    async fn verify(&mut self, token: &str) -> Reply {
        self.verify_with(token, PASSWORD).await
    }

    async fn verify_with(&mut self, token: &str, password: &str) -> Reply {
        let body = json!({ "token": token, "password": password });
        self.post("/verify-email", body).await
    }

    /// Signs in to it, too.
    async fn create_account(&mut self, email: &str) {
        self.sign_up(email, PASSWORD)
            .await
            .expect(StatusCode::ACCEPTED);
        let token = token_in(&next_mail(email).await);
        self.verify(&token).await.expect(StatusCode::NO_CONTENT);
    }

    async fn enable_totp(&mut self) -> (Vec<u8>, Vec<String>) {
        let setup = self
            .post("/totp/setup", json!({ "password": PASSWORD }))
            .await;
        let setup = setup.expect(StatusCode::OK).body;
        let encoded = setup["secret"].as_str().unwrap();
        assert!(setup["uri"].as_str().unwrap().contains(encoded));
        let secret = BASE32_NOPAD.decode(encoded.as_bytes()).unwrap();
        // Not right before the step changes, which would make the code too old.
        let elapsed = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() % 30;
        if elapsed >= 28 {
            tokio::time::sleep(Duration::from_secs(30 - elapsed)).await;
        }
        // The oldest acceptable step, which leaves two newer ones for later.
        let code = totp::code_at(&secret, totp::current_step() - 1);
        let reply = self.post("/totp/enable", json!({ "code": code })).await;
        let codes =
            serde_json::from_value(reply.expect(StatusCode::OK).body["recovery_codes"].take());
        (secret, codes.unwrap())
    }

    /// Goes through the provider and back. `profile` is what it reports.
    async fn oauth(&mut self, provider: &str, profile: &Value) -> Reply {
        let start = self.get(&format!("/oauth/{provider}/start")).await;
        let url: url::Url = start
            .expect(StatusCode::SEE_OTHER)
            .location()
            .parse()
            .unwrap();
        let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(query["code_challenge_method"], "S256");
        let path = format!("/oauth/{provider}/callback");
        assert_eq!(
            query["redirect_uri"],
            format!("https://feed.test/api/auth{path}")
        );
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("state", &query["state"])
            .append_pair("code", &profile.to_string())
            .finish();
        self.get(&format!("{path}?{query}")).await
    }

    fn session(&self) -> Option<&String> {
        self.cookies.get("__Host-session")
    }
}

fn new_email() -> String {
    format!("{}@example.com", Uuid::new_v4().simple())
}

/// The next unread mail to `to`. Tests share one queue, so mail for others is
/// set aside for them.
async fn next_mail(to: &str) -> Email {
    static MAILBOX: LazyLock<Mutex<Vec<Email>>> = LazyLock::new(Mutex::default);
    let worker = pool("feed_worker").await;
    for _ in 0..100 {
        let mut mailbox = MAILBOX.lock().await;
        let mut received = feed_mail::receive(&worker, &key_ring(), 50).await.unwrap();
        // They come in any order.
        received.sort_by_key(|queued| queued.id);
        for queued in received {
            feed_mail::delete(&worker, queued.id).await.unwrap();
            mailbox.extend(queued.email);
        }
        if let Some(index) = mailbox.iter().position(|email| email.to == to) {
            return mailbox.remove(index);
        }
        drop(mailbox);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("no mail for {to}");
}

fn token_in(email: &Email) -> String {
    let (_, rest) = email.body.split_once("#token=").expect(&email.body);
    rest.split_whitespace().next().unwrap().to_owned()
}

async fn execute(sql: &'static str, email: &str) {
    let done = sqlx::query(sql)
        .bind(email)
        .execute(&mut connect("postgres").await)
        .await
        .unwrap();
    assert!(done.rows_affected() > 0);
}

// ------------------------------------------------------- accounts and login ----

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn signup_needs_verification_before_login() {
    let server = Server::start().await;
    let mut browser = server.browser().await;
    let email = new_email();
    browser
        .sign_up(&email.to_uppercase(), PASSWORD)
        .await
        .expect(StatusCode::ACCEPTED);
    browser
        .login(&email, PASSWORD)
        .await
        .expect_error(StatusCode::UNAUTHORIZED, "invalid_credentials");

    let mail = next_mail(&email).await;
    assert!(mail.body.contains("https://feed.test/verify-email#token="));
    let token = token_in(&mail);
    browser.verify(&token).await.expect(StatusCode::NO_CONTENT);
    // Whoever has both the mail and the password is signed in.
    assert_eq!(browser.get("/me").await.body["email"], email);
    browser
        .verify(&token)
        .await
        .expect_error(StatusCode::BAD_REQUEST, "invalid_token");

    let reply = browser.login(&email, PASSWORD).await.expect(StatusCode::OK);
    assert_eq!(reply.body["totp_required"], false);
    assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
    let me = browser.get("/me").await.expect(StatusCode::OK).body;
    assert_eq!(me["email"], email);
    assert_eq!(me["role"], "owner");

    let stolen = browser.clone();
    browser
        .post("/logout", json!({}))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert!(browser.session().is_none());
    // Logging out ends the session, rather than just forgetting the cookie.
    stolen
        .clone()
        .get("/me")
        .await
        .expect_error(StatusCode::UNAUTHORIZED, "not_signed_in");
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn responses_do_not_reveal_whether_an_account_exists() {
    let server = Server::start().await;
    let mut browser = server.browser().await;
    let (known, unknown) = (new_email(), new_email());
    browser.create_account(&known).await;

    let taken = browser.sign_up(&known, NEW_PASSWORD).await;
    let free = browser.sign_up(&unknown, NEW_PASSWORD).await;
    assert_eq!((taken.status, &taken.body), (free.status, &free.body));
    assert!(next_mail(&known).await.subject.contains("already have"));
    // The attempt changed nothing for the owner.
    browser.login(&known, PASSWORD).await.expect(StatusCode::OK);

    let nobody = new_email();
    let known_reset = browser
        .post("/password/forgot", json!({ "email": known }))
        .await;
    let unknown_reset = browser
        .post("/password/forgot", json!({ "email": nobody }))
        .await;
    assert_eq!(known_reset.status, StatusCode::ACCEPTED);
    assert_eq!(unknown_reset.status, StatusCode::ACCEPTED);

    let wrong = browser.login(&known, NEW_PASSWORD).await;
    let missing = browser.login(&nobody, NEW_PASSWORD).await;
    assert_eq!((wrong.status, wrong.body), (missing.status, missing.body));
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn weak_and_breached_passwords_are_refused() {
    let server = Server::start().await;
    let mut browser = server.browser().await;
    for (password, code) in [
        ("elevenchars", "password_too_short"),
        (BREACHED, "password_breached"),
        (&"x".repeat(1025), "password_too_long"),
    ] {
        browser
            .sign_up(&new_email(), password)
            .await
            .expect_error(StatusCode::UNPROCESSABLE_ENTITY, code);
    }
    browser
        .sign_up("not an address", PASSWORD)
        .await
        .expect_error(StatusCode::UNPROCESSABLE_ENTITY, "email");
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn each_signup_link_activates_only_its_own_password() {
    let server = Server::start().await;
    let (mut squatter, mut owner) = (server.browser().await, server.browser().await);
    let email = new_email();
    squatter
        .sign_up(&email, "the squatter's password")
        .await
        .expect(StatusCode::ACCEPTED);
    let squatters_token = token_in(&next_mail(&email).await);
    owner
        .sign_up(&email, PASSWORD)
        .await
        .expect(StatusCode::ACCEPTED);
    let token = token_in(&next_mail(&email).await);
    owner.verify(&token).await.expect(StatusCode::NO_CONTENT);

    owner.login(&email, PASSWORD).await.expect(StatusCode::OK);
    squatter
        .login(&email, "the squatter's password")
        .await
        .expect(StatusCode::UNAUTHORIZED);
    owner
        .verify(&squatters_token)
        .await
        .expect(StatusCode::BAD_REQUEST);
}

/// Somebody signs up with the address of somebody else, who then follows the link
/// in the mail. That must not give the first one an account with that address.
#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_signup_link_does_nothing_without_the_password() {
    let server = Server::start().await;
    let (mut stranger, mut owner) = (server.browser().await, server.browser().await);
    let email = new_email();
    stranger
        .sign_up(&email, "the stranger's password")
        .await
        .expect(StatusCode::ACCEPTED);
    let token = token_in(&next_mail(&email).await);
    owner
        .verify(&token)
        .await
        .expect_error(StatusCode::UNAUTHORIZED, "invalid_credentials");
    assert!(owner.session().is_none());
    stranger
        .login(&email, "the stranger's password")
        .await
        .expect(StatusCode::UNAUTHORIZED);
    // One link is not good for many guesses.
    let mut last = StatusCode::UNAUTHORIZED;
    for guess in 0..10 {
        last = owner
            .verify_with(&token, &format!("another guess {guess}"))
            .await
            .status;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn password_reset_works_once_and_ends_all_sessions() {
    let server = Server::start().await;
    let (mut signed_in, email) = server.signed_in().await;
    let mut browser = server.browser().await;
    browser
        .post("/password/forgot", json!({ "email": email }))
        .await
        .expect(StatusCode::ACCEPTED);
    let token = token_in(&next_mail(&email).await);

    // Neither a rejected password nor the wrong endpoint uses up the link.
    let reset = |password: &str| json!({ "token": token, "password": password });
    browser
        .post("/password/reset", reset("short"))
        .await
        .expect(StatusCode::UNPROCESSABLE_ENTITY);
    browser.verify(&token).await.expect(StatusCode::BAD_REQUEST);

    browser
        .post("/password/reset", reset(NEW_PASSWORD))
        .await
        .expect(StatusCode::NO_CONTENT);
    browser
        .post("/password/reset", reset(PASSWORD))
        .await
        .expect_error(StatusCode::BAD_REQUEST, "invalid_token");
    signed_in.get("/me").await.expect(StatusCode::UNAUTHORIZED);
    browser
        .login(&email, PASSWORD)
        .await
        .expect(StatusCode::UNAUTHORIZED);
    browser
        .login(&email, NEW_PASSWORD)
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn links_and_sessions_expire() {
    let server = Server::start().await;
    let (mut browser, email) = server.signed_in().await;
    browser
        .post("/password/forgot", json!({ "email": email }))
        .await
        .expect(StatusCode::ACCEPTED);
    let token = token_in(&next_mail(&email).await);
    execute(
        "UPDATE app.auth_tokens t SET expires_at = now() FROM app.users u
         WHERE u.id = t.user_id AND u.email = $1",
        &email,
    )
    .await;
    browser
        .post(
            "/password/reset",
            json!({ "token": token, "password": NEW_PASSWORD }),
        )
        .await
        .expect_error(StatusCode::BAD_REQUEST, "invalid_token");

    execute(
        "UPDATE app.sessions s SET last_seen_at = now() - interval '13 hours' FROM app.users u
         WHERE u.id = s.user_id AND u.email = $1",
        &email,
    )
    .await;
    browser.get("/me").await.expect(StatusCode::UNAUTHORIZED);
    browser.login(&email, PASSWORD).await.expect(StatusCode::OK);
    browser.get("/me").await.expect(StatusCode::OK);
    execute(
        "UPDATE app.sessions s SET expires_at = now() FROM app.users u
         WHERE u.id = s.user_id AND u.email = $1",
        &email,
    )
    .await;
    browser.get("/me").await.expect(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn repeated_failures_stop_whoever_guesses_but_not_the_owner() {
    let server = Server::start().await;
    let (mut signed_in, email) = server.signed_in().await;
    let attacker = server.browser().await;
    // Simultaneous guesses must not get past the limit either.
    let mut guesses = tokio::task::JoinSet::new();
    for _ in 0..12 {
        let (mut browser, email) = (attacker.clone(), email.clone());
        guesses.spawn(async move { browser.login(&email, NEW_PASSWORD).await.status });
    }
    let results = guesses.join_all().await;
    let checked = results
        .iter()
        .filter(|status| **status == StatusCode::UNAUTHORIZED)
        .count();
    assert_eq!(checked, 5, "{results:?}");
    let reply = attacker.clone().login(&email, PASSWORD).await;
    let retry = reply.headers[header::RETRY_AFTER].to_str().unwrap();
    let retry: u64 = retry.parse().unwrap();
    assert!((1..=5).contains(&retry), "{retry}");
    reply.expect_error(StatusCode::TOO_MANY_REQUESTS, "throttled");

    // Elsewhere, nothing changed.
    let mut browser = server.browser().await;
    browser.login(&email, PASSWORD).await.expect(StatusCode::OK);

    // So many guesses from everywhere stop all strangers, but not a browser that
    // was signed in before. Its proof is worth nothing for another account.
    execute(
        "UPDATE app.throttle SET attempts = 99
         WHERE key = encode(sha256(convert_to('login-email:' || $1, 'UTF8')), 'hex')",
        &email,
    )
    .await;
    let mut stranger = server.browser().await;
    let (mut other, _) = server.signed_in().await;
    for (browser, password, expected) in [
        (&mut stranger, NEW_PASSWORD, StatusCode::UNAUTHORIZED),
        (&mut other, PASSWORD, StatusCode::TOO_MANY_REQUESTS),
        (&mut signed_in, PASSWORD, StatusCode::OK),
    ] {
        browser.login(&email, password).await.expect(expected);
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn one_address_or_tenant_can_only_ask_so_much() {
    let server = Server::start().await;
    let (mut browser, _) = server.signed_in().await;
    let mut refused = None;
    for _ in 0..700 {
        let reply = browser.get("/providers").await;
        if reply.status != StatusCode::OK {
            refused = Some(reply);
            break;
        }
    }
    let refused = refused.expect("no limit for one address");
    assert!(refused.headers.contains_key(header::RETRY_AFTER));
    refused.expect_error(StatusCode::TOO_MANY_REQUESTS, "throttled");
    // Nor does it help to come from many.
    let replies = (0..1500_u16).map(|n| {
        let mut browser = browser.clone();
        browser.ip = format!("2001:db8:{n:x}::1");
        async move { browser.get("/me").await.status }
    });
    let statuses: Vec<StatusCode> = stream::iter(replies).buffer_unordered(50).collect().await;
    assert!(
        statuses.contains(&StatusCode::TOO_MANY_REQUESTS),
        "no limit for one tenant"
    );
    let (mut other, _) = server.signed_in().await;
    other.get("/me").await.expect(StatusCode::OK);

    // Passwords cost far more than anything else.
    let mut guesser = server.browser().await;
    let mut statuses = Vec::new();
    for _ in 0..31 {
        statuses.push(guesser.sign_up("no address", "short").await.status);
    }
    assert_eq!(statuses[29], StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(statuses[30], StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_page_left_open_does_not_keep_its_session_alive() {
    let server = Server::start().await;
    let (mut browser, email) = server.signed_in().await;
    for (path, expected) in [
        ("/api/overview", StatusCode::UNAUTHORIZED),
        ("/api/items", StatusCode::OK),
    ] {
        execute(
            "UPDATE app.sessions s SET last_seen_at = now() - interval '11 hours' FROM app.users u
             WHERE u.id = s.user_id AND u.email = $1",
            &email,
        )
        .await;
        browser.get(path).await.expect(StatusCode::OK);
        execute(
            "UPDATE app.sessions s SET last_seen_at = last_seen_at - interval '2 hours' FROM app.users u
             WHERE u.id = s.user_id AND u.email = $1",
            &email,
        )
        .await;
        browser.get("/me").await.expect(expected);
        if expected != StatusCode::OK {
            browser.login(&email, PASSWORD).await.expect(StatusCode::OK);
        }
    }
}

// ----------------------------------------------------------------- sessions ----

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn sessions_are_listed_and_revocable_only_by_their_owner() {
    let server = Server::start().await;
    let (mut laptop, email) = server.signed_in().await;
    let mut phone = server.browser().await;
    phone.login(&email, PASSWORD).await.expect(StatusCode::OK);

    let list = laptop.get("/sessions").await.expect(StatusCode::OK).body;
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 2);
    let (current, other): (Vec<_>, Vec<_>) = list.iter().partition(|s| s["current"] == true);
    assert_eq!(current[0]["ip"], laptop.ip);
    assert_eq!(current[0]["user_agent"], "test browser");
    let other = format!("/sessions/{}", other[0]["id"].as_str().unwrap());

    let (mut stranger, _) = server.signed_in().await;
    stranger
        .send(Method::DELETE, &other, None)
        .await
        .expect_error(StatusCode::NOT_FOUND, "not_found");
    phone.get("/me").await.expect(StatusCode::OK);

    laptop
        .send(Method::DELETE, &other, None)
        .await
        .expect(StatusCode::NO_CONTENT);
    phone.get("/me").await.expect(StatusCode::UNAUTHORIZED);

    phone.login(&email, PASSWORD).await.expect(StatusCode::OK);
    laptop
        .send(Method::DELETE, "/sessions", None)
        .await
        .expect(StatusCode::NO_CONTENT);
    phone.get("/me").await.expect(StatusCode::UNAUTHORIZED);
    laptop.get("/me").await.expect(StatusCode::UNAUTHORIZED);
    stranger.get("/me").await.expect(StatusCode::OK);
}

// ------------------------------------------------------------ second factor ----

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn second_factor_is_required_and_codes_work_once() {
    let server = Server::start().await;
    let (mut browser, email) = server.signed_in().await;
    let mut other = server.browser().await;
    other.login(&email, PASSWORD).await.expect(StatusCode::OK);
    let mut old_token = browser.clone();
    let (secret, recovery) = browser.enable_totp().await;
    assert_eq!(recovery.len(), 10);
    // Privileges changed: a new token here, and no session elsewhere.
    browser.get("/me").await.expect(StatusCode::OK);
    old_token.get("/me").await.expect(StatusCode::UNAUTHORIZED);
    other.get("/me").await.expect(StatusCode::UNAUTHORIZED);

    let reply = other.login(&email, PASSWORD).await.expect(StatusCode::OK);
    assert_eq!(reply.body["totp_required"], true);
    for path in ["/me", "/sessions"] {
        other.get(path).await.expect(StatusCode::UNAUTHORIZED);
    }
    other
        .post("/totp/setup", json!({ "password": PASSWORD }))
        .await
        .expect(StatusCode::UNAUTHORIZED);

    let pending = other.session().cloned();
    let used = totp::code_at(&secret, totp::current_step() - 1);
    let fresh = totp::code_at(&secret, totp::current_step());
    other
        .post("/login/totp", json!({ "code": used }))
        .await
        .expect_error(StatusCode::BAD_REQUEST, "invalid_code");
    other
        .post("/login/totp", json!({ "code": fresh }))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_ne!(other.session().cloned(), pending);
    other.get("/me").await.expect(StatusCode::OK);

    let mut third = server.browser().await;
    third.login(&email, PASSWORD).await.expect(StatusCode::OK);
    third
        .post("/login/totp", json!({ "code": fresh }))
        .await
        .expect_error(StatusCode::BAD_REQUEST, "invalid_code");
    let recovery = recovery[0].to_lowercase();
    third
        .post("/login/totp", json!({ "code": recovery }))
        .await
        .expect(StatusCode::NO_CONTENT);
    third
        .post("/totp/disable", json!({ "code": recovery }))
        .await
        .expect_error(StatusCode::BAD_REQUEST, "invalid_code");
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn second_factor_guesses_are_limited_across_sessions() {
    let server = Server::start().await;
    let (mut browser, email) = server.signed_in().await;
    browser.enable_totp().await;
    let mut statuses = Vec::new();
    for _ in 0..6 {
        let mut guesser = server.browser().await;
        guesser.login(&email, PASSWORD).await.expect(StatusCode::OK);
        let reply = guesser.post("/login/totp", json!({ "code": "x" })).await;
        statuses.push(reply.status);
    }
    assert_eq!(statuses[..5], [StatusCode::BAD_REQUEST; 5]);
    assert_eq!(statuses[5], StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn second_factor_can_be_turned_off_with_a_code() {
    let server = Server::start().await;
    let (mut browser, email) = server.signed_in().await;
    // With a stolen session alone, nobody can keep the owner out.
    for password in ["", NEW_PASSWORD] {
        browser
            .post("/totp/setup", json!({ "password": password }))
            .await
            .expect_error(StatusCode::UNAUTHORIZED, "invalid_credentials");
    }
    let (secret, _) = browser.enable_totp().await;
    assert!(next_mail(&email).await.subject.contains("turned on"));
    browser
        .post("/totp/setup", json!({ "password": PASSWORD }))
        .await
        .expect_error(StatusCode::CONFLICT, "conflict");
    let code = totp::code_at(&secret, totp::current_step());
    browser
        .post("/totp/disable", json!({ "code": code }))
        .await
        .expect(StatusCode::NO_CONTENT);
    let reply = browser.login(&email, PASSWORD).await.expect(StatusCode::OK);
    assert_eq!(reply.body["totp_required"], false);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn superadmins_can_do_nothing_without_a_second_factor() {
    let server = Server::start().await;
    let (mut browser, email) = server.signed_in().await;
    execute(
        "UPDATE app.users SET role = 'superadmin' WHERE email = $1",
        &email,
    )
    .await;
    let me = browser.get("/me").await.expect(StatusCode::OK).body;
    assert_eq!(me["totp_enrolment_required"], true);
    browser
        .get("/sessions")
        .await
        .expect_error(StatusCode::FORBIDDEN, "totp_enrolment_required");
    let (secret, _) = browser.enable_totp().await;
    browser.get("/sessions").await.expect(StatusCode::OK);
    let code = totp::code_at(&secret, totp::current_step());
    browser
        .post("/totp/disable", json!({ "code": code }))
        .await
        .expect_error(StatusCode::FORBIDDEN, "forbidden");
}

// -------------------------------------------------------------------- oauth ----

fn github(id: u64, email: &str, verified: bool) -> Value {
    json!({ "id": id, "emails": [
        { "email": "other@example.com", "primary": false, "verified": true },
        { "email": email, "primary": true, "verified": verified },
    ]})
}

fn new_id() -> u64 {
    Uuid::new_v4().as_u64_pair().0
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn oauth_creates_then_reuses_an_account() {
    let server = Server::start().await;
    let (email, id) = (new_email(), new_id());
    for profile in [
        github(id, &email, true),
        // The provider's stable id decides, not the address.
        github(id, &new_email(), false),
    ] {
        let mut browser = server.browser().await;
        let reply = browser.oauth("github", &profile).await;
        assert_eq!(reply.location(), "/app");
        assert_eq!(browser.get("/me").await.body["email"], email);
        assert!(!browser.cookies.contains_key("__Host-oauth"));
    }
    // A second provider with the same verified address joins the same account.
    let mut browser = server.browser().await;
    let google = json!({ "sub": new_id().to_string(), "email": email, "email_verified": true });
    browser.oauth("google", &google).await;
    assert_eq!(browser.get("/me").await.body["email"], email);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn oauth_does_not_trust_unverified_addresses() {
    let server = Server::start().await;
    let (_, victim) = server.signed_in().await;
    let google = json!({ "sub": new_id().to_string(), "email": victim, "email_verified": false });
    for (provider, profile) in [
        ("github", github(new_id(), &victim, false)),
        ("google", google),
    ] {
        let mut attacker = server.browser().await;
        let reply = attacker.oauth(provider, &profile).await;
        assert_eq!(reply.location(), "/login?error=oauth");
        assert!(attacker.session().is_none());
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn oauth_voids_a_squatters_pending_signup() {
    let server = Server::start().await;
    let (mut squatter, mut owner) = (server.browser().await, server.browser().await);
    let email = new_email();
    squatter
        .sign_up(&email, PASSWORD)
        .await
        .expect(StatusCode::ACCEPTED);
    let token = token_in(&next_mail(&email).await);
    owner.oauth("github", &github(new_id(), &email, true)).await;
    assert_eq!(owner.get("/me").await.body["email"], email);
    owner.verify(&token).await.expect(StatusCode::BAD_REQUEST);
    squatter
        .login(&email, PASSWORD)
        .await
        .expect(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn oauth_still_asks_for_the_second_factor() {
    let server = Server::start().await;
    let (mut browser, email) = server.signed_in().await;
    browser.enable_totp().await;
    let mut other = server.browser().await;
    let reply = other.oauth("github", &github(new_id(), &email, true)).await;
    assert_eq!(reply.location(), "/login/totp");
    other.get("/me").await.expect(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn oauth_callbacks_must_match_the_browser_that_started() {
    let server = Server::start().await;
    let mut browser = server.browser().await;
    let callback = "/oauth/github/callback?state=forged&code=x";
    let reply = browser.get(callback).await;
    assert_eq!(reply.location(), "/login?error=oauth");
    browser
        .get("/oauth/github/start")
        .await
        .expect(StatusCode::SEE_OTHER);
    let reply = browser.get(callback).await;
    assert_eq!(reply.location(), "/login?error=oauth");
    assert!(browser.session().is_none());
    browser
        .get("/oauth/unknown/start")
        .await
        .expect_error(StatusCode::NOT_FOUND, "not_found");
}

// ------------------------------------------------------------------ storage ----

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn no_credential_is_stored_in_plain_text() {
    let server = Server::start().await;
    let (mut browser, email) = server.signed_in().await;
    let (secret, recovery) = browser.enable_totp().await;
    let session = browser.session().unwrap().clone();
    browser
        .post("/password/forgot", json!({ "email": email }))
        .await
        .expect(StatusCode::ACCEPTED);

    // Dumped before the mail is taken from the queue.
    let mut db = connect("postgres").await;
    let mut dump = String::new();
    for table in [
        "app.users",
        "app.sessions",
        "app.auth_tokens",
        "app.recovery_codes",
        "app.throttle",
        "keystore.tenant_keys",
        "pgmq.q_email",
    ] {
        let sql = format!("SELECT coalesce(string_agg(t::text, E'\\n'), '') FROM {table} t");
        let rows: String = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_one(&mut db)
            .await
            .unwrap();
        // Addresses may appear only in the users table.
        assert_eq!(rows.contains(&email), table == "app.users", "{table}");
        dump.push_str(&rows);
    }
    // That the second factor was turned on.
    next_mail(&email).await;
    let reset = token_in(&next_mail(&email).await);
    let hex = |bytes: &[u8]| data_encoding::HEXLOWER.encode(bytes);
    for (what, value) in [
        ("password", PASSWORD.to_owned()),
        ("totp secret", hex(&secret)),
        ("recovery code", recovery[0].replace('-', "")),
        ("session token", session.clone()),
        ("session token bytes", hex(session.as_bytes())),
        ("reset token", reset.clone()),
        ("reset token bytes", hex(reset.as_bytes())),
    ] {
        assert!(!dump.contains(&value), "{what} is stored in plain text");
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn people_who_sign_in_at_the_same_moment_do_not_block_each_other() {
    let server = Server::start().await;
    let (_, email) = server.signed_in().await;
    for _ in 0..10 {
        let mut browsers = Vec::new();
        for _ in 0..4 {
            browsers.push(server.browser().await);
        }
        let [a, b, c, d] = browsers.as_mut_slice() else {
            unreachable!()
        };
        let replies = tokio::join!(
            a.login(&email, PASSWORD),
            b.login(&email, PASSWORD),
            c.login(&email, PASSWORD),
            d.login(&email, PASSWORD),
        );
        for reply in [replies.0, replies.1, replies.2, replies.3] {
            reply.expect(StatusCode::OK);
        }
    }
}
