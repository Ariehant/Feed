//! Invitations, and what members may do.

use super::*;

const TEAM: &str = "UPDATE app.tenants SET plan = 'team'
                    WHERE id = (SELECT tenant_id FROM app.users WHERE email = $1)";

async fn owner(server: &Server) -> (Browser, String) {
    let (browser, email) = server.signed_in().await;
    execute(TEAM, &email).await;
    (browser, email)
}

async fn invite(browser: &mut Browser, email: &str) -> Reply {
    browser
        .post("/api/team/invitations", json!({ "email": email }))
        .await
}

async fn accept(browser: &mut Browser, token: &str) -> Reply {
    let body = json!({ "token": token, "password": PASSWORD });
    browser.post("/accept-invitation", body).await
}

/// Invites somebody and signs them in.
async fn member(server: &Server, owner: &mut Browser) -> (Browser, String) {
    let email = new_email();
    invite(owner, &email).await.expect(StatusCode::CREATED);
    let mut browser = server.browser().await;
    let token = token_in(&next_mail(&email).await);
    accept(&mut browser, &token)
        .await
        .expect(StatusCode::NO_CONTENT);
    browser.login(&email, PASSWORD).await.expect(StatusCode::OK);
    (browser, email)
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn an_invited_person_joins_as_a_member_once() {
    let server = Server::start().await;
    let (mut owner, owner_email) = owner(&server).await;
    let email = new_email();
    invite(&mut owner, &email.to_uppercase())
        .await
        .expect(StatusCode::CREATED);
    invite(&mut owner, &email)
        .await
        .expect_error(StatusCode::CONFLICT, "conflict");
    let team = owner.get("/api/team").await.expect(StatusCode::OK).body;
    assert_eq!(team["seats"], 10);
    assert_eq!(team["invitations"][0]["email"], email);

    let mail = next_mail(&email).await;
    assert!(mail.body.contains(&owner_email));
    assert!(
        mail.body
            .contains("https://feed.test/accept-invitation#token=")
    );
    let token = token_in(&mail);
    let mut browser = server.browser().await;
    let weak = json!({ "token": token, "password": "short" });
    browser
        .post("/accept-invitation", weak)
        .await
        .expect_error(StatusCode::UNPROCESSABLE_ENTITY, "password_too_short");
    accept(&mut browser, &token)
        .await
        .expect(StatusCode::NO_CONTENT);
    for token in [token.as_str(), "unknown", ""] {
        accept(&mut browser, token)
            .await
            .expect_error(StatusCode::BAD_REQUEST, "invalid_token");
    }
    browser.login(&email, PASSWORD).await.expect(StatusCode::OK);
    let me = browser.get("/me").await.expect(StatusCode::OK).body;
    assert_eq!(me["role"], "member");
    let team = browser.get("/api/team").await.expect(StatusCode::OK).body;
    assert_eq!(team["members"].as_array().unwrap().len(), 2);
    assert_eq!(team["invitations"], json!([]));
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn members_read_and_triage_but_do_not_manage() {
    let server = Server::start().await;
    let (mut owner, _) = owner(&server).await;
    let (mut member, member_email) = member(&server, &mut owner).await;
    let url = format!("https://{}.example.com/", Uuid::new_v4().simple());
    let added = owner.post("/api/feeds", json!({ "url": url })).await;
    let feed = format!("/api/feeds/{}", added.body["id"].as_str().unwrap());
    let team = owner.get("/api/team").await.body;
    let id = |index: usize| team["members"][index]["id"].as_str().unwrap().to_owned();
    let (owner_id, member_id) = (id(0), id(1));

    assert_eq!(member.get("/api/feeds").await.body[0]["url"], json!(url));
    for path in ["/api/items", "/api/policy", "/api/model", "/api/overview"] {
        member.get(path).await.expect(StatusCode::OK);
    }
    let model = json!({ "endpoint": "https://llm.example.com/", "model": "m", "api_key": "k-123" });
    for (method, path, body) in [
        (Method::POST, "/api/feeds", json!({ "url": url })),
        (Method::PATCH, &feed, json!({ "enabled": false })),
        (Method::DELETE, &feed, json!({})),
        (Method::POST, "/api/webhooks", json!({ "name": "x" })),
        (Method::PUT, "/api/policy", json!({ "keywords": [] })),
        (Method::PUT, "/api/model", model),
        (Method::DELETE, "/api/model", json!({})),
        (
            Method::POST,
            "/api/team/invitations",
            json!({ "email": new_email() }),
        ),
        (Method::DELETE, &format!("/api/team/{owner_id}"), json!({})),
        (Method::DELETE, &format!("/api/team/{member_id}"), json!({})),
        (
            Method::DELETE,
            &format!("/api/team/invitations/{member_id}"),
            json!({}),
        ),
    ] {
        member
            .send(method, path, Some(body))
            .await
            .expect_error(StatusCode::FORBIDDEN, "forbidden");
    }

    // Neither can the owner be removed, nor somebody else's member.
    let (mut stranger, _) = self::owner(&server).await;
    for (browser, id) in [(&mut owner, &owner_id), (&mut stranger, &member_id)] {
        browser
            .send(Method::DELETE, &format!("/api/team/{id}"), None)
            .await
            .expect_error(StatusCode::NOT_FOUND, "not_found");
    }
    owner
        .send(Method::DELETE, &format!("/api/team/{member_id}"), None)
        .await
        .expect(StatusCode::NO_CONTENT);
    member
        .get("/api/items")
        .await
        .expect_error(StatusCode::UNAUTHORIZED, "not_signed_in");
    member
        .login(&member_email, PASSWORD)
        .await
        .expect_error(StatusCode::UNAUTHORIZED, "invalid_credentials");
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn seats_are_limited_also_when_the_plan_shrinks() {
    let server = Server::start().await;
    let (mut free, _) = server.signed_in().await;
    invite(&mut free, &new_email())
        .await
        .expect_error(StatusCode::FORBIDDEN, "no_seat_left");

    let (mut owner, owner_email) = owner(&server).await;
    let invited: Vec<String> = (0..9).map(|_| new_email()).collect();
    for email in &invited {
        invite(&mut owner, email).await.expect(StatusCode::CREATED);
    }
    invite(&mut owner, &new_email())
        .await
        .expect_error(StatusCode::FORBIDDEN, "no_seat_left");
    let id = owner.get("/api/team").await.body["invitations"][0]["id"].take();
    let path = format!("/api/team/invitations/{}", id.as_str().unwrap());
    let withdrawn = token_in(&next_mail(&invited[0]).await);
    owner
        .send(Method::DELETE, &path, None)
        .await
        .expect(StatusCode::NO_CONTENT);
    let mut browser = server.browser().await;
    accept(&mut browser, &withdrawn)
        .await
        .expect_error(StatusCode::BAD_REQUEST, "invalid_token");

    let token = token_in(&next_mail(&invited[1]).await);
    let shrink = "UPDATE app.tenants SET plan = 'pro' WHERE id = (SELECT tenant_id FROM app.users WHERE email = $1)";
    execute(shrink, &owner_email).await;
    accept(&mut browser, &token)
        .await
        .expect_error(StatusCode::FORBIDDEN, "no_seat_left");
    execute(TEAM, &owner_email).await;
    accept(&mut browser, &token)
        .await
        .expect(StatusCode::NO_CONTENT);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn an_address_with_an_account_cannot_join_but_an_unconfirmed_one_can() {
    let server = Server::start().await;
    let (mut owner, _) = owner(&server).await;
    let (mut other, address) = server.signed_in().await;
    // The inviter does not learn that there is an account.
    invite(&mut owner, &address)
        .await
        .expect(StatusCode::CREATED);
    let token = token_in(&next_mail(&address).await);
    accept(&mut other, &token)
        .await
        .expect_error(StatusCode::CONFLICT, "conflict");
    assert_eq!(other.get("/me").await.body["role"], "owner");

    let waiting = new_email();
    let mut browser = server.browser().await;
    browser
        .sign_up(&waiting, NEW_PASSWORD)
        .await
        .expect(StatusCode::ACCEPTED);
    let confirmation = token_in(&next_mail(&waiting).await);
    invite(&mut owner, &waiting)
        .await
        .expect(StatusCode::CREATED);
    let token = token_in(&next_mail(&waiting).await);
    accept(&mut browser, &token)
        .await
        .expect(StatusCode::NO_CONTENT);
    browser
        .verify(&confirmation)
        .await
        .expect_error(StatusCode::BAD_REQUEST, "invalid_token");
    browser
        .login(&waiting, PASSWORD)
        .await
        .expect(StatusCode::OK);
    assert_eq!(browser.get("/me").await.body["role"], "member");
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn who_joined_last_loses_the_seat_but_not_the_account() {
    let server = Server::start().await;
    let (mut owner, owner_email) = owner(&server).await;
    let (mut first, first_email) = member(&server, &mut owner).await;
    let (mut second, second_email) = member(&server, &mut owner).await;
    // No plan has two seats, so one of three is missing after this.
    let shrink = "UPDATE app.tenants SET plan = 'pro' WHERE id = (SELECT tenant_id FROM app.users WHERE email = $1)";
    execute(shrink, &owner_email).await;
    // Even if the owner's account is the newest.
    let late = "UPDATE app.users SET created_at = now() WHERE email = $1";
    execute(late, &owner_email).await;
    let team = owner.get("/api/team").await.expect(StatusCode::OK).body;
    for member in team["members"].as_array().unwrap() {
        assert_eq!(member["seated"], member["email"] == *owner_email);
    }
    for browser in [&mut first, &mut second] {
        for path in [
            "/api/items",
            "/api/feeds",
            "/api/overview",
            "/api/search?q=x",
        ] {
            let refused = browser.get(path).await;
            refused.expect_error(StatusCode::FORBIDDEN, "unseated");
        }
        let me = browser.get("/me").await.expect(StatusCode::OK).body;
        assert_eq!(me["seated"], false);
        browser.get("/sessions").await.expect(StatusCode::OK);
    }
    execute(TEAM, &owner_email).await;
    first.get("/api/items").await.expect(StatusCode::OK);
    second
        .login(&second_email, PASSWORD)
        .await
        .expect(StatusCode::OK);
    second.get("/api/items").await.expect(StatusCode::OK);
    assert_eq!(first.get("/me").await.body["email"], first_email);
}
