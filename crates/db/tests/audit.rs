//! The audit log cannot be changed unnoticed, and a tenant's key can be
//! replaced. Run with `scripts/test-db.sh`.
#![allow(clippy::unwrap_used, reason = "integration test")]

use feed_crypto::{KeyRing, Purpose};
use feed_db::{
    TenantTx,
    audit::{self, Actor},
    keystore,
};
use feed_testing::{connect, direct, key_ring, pool};
use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, PgConnection, PgPool};
use uuid::Uuid;

type Entry = (i64, String, Option<String>, Option<String>, String, Value);

async fn tenant(db: &mut PgConnection) -> (Uuid, Uuid) {
    let (tenant, user) = (Uuid::new_v4(), Uuid::new_v4());
    sqlx::query("INSERT INTO app.tenants (id, slug, name) VALUES ($1, 't-' || $1::uuid, 'x')")
        .bind(tenant)
        .execute(&mut *db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO app.users (id, tenant_id, email) VALUES ($1, $2, $1::uuid || '@example.com')",
    )
    .bind(user)
    .bind(tenant)
    .execute(db)
    .await
    .unwrap();
    (tenant, user)
}

async fn entries(db: &mut PgConnection, tenant: Uuid) -> Vec<Entry> {
    sqlx::query_as(
        "SELECT seq, actor_kind, actor_email, host(ip), action, details
         FROM app.audit_log WHERE tenant_id = $1 ORDER BY seq",
    )
    .bind(tenant)
    .fetch_all(db)
    .await
    .unwrap()
}

async fn breaks(tenant: Uuid) -> Option<i64> {
    sqlx::query_scalar("SELECT seq FROM app.audit_breaks() WHERE tenant_id = $1")
        .bind(tenant)
        .fetch_optional(&mut connect("feed_superadmin").await)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn entries_say_who_did_what_and_cannot_be_forged() {
    let mut db = connect("postgres").await;
    let (a, user) = tenant(&mut db).await;
    let (b, _) = tenant(&mut db).await;
    let by = Actor {
        user: Some(user),
        ip: Some("::ffff:192.0.2.9".parse().unwrap()),
    };
    let web = pool("feed_web").await;
    let mut tx = TenantTx::begin(&web, a).await.unwrap();
    audit::record(&mut tx, "x.first", by, json!({"n": 1}))
        .await
        .unwrap();
    audit::record(&mut tx, "x.second", by, json!({}))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // What did not happen leaves no trace, and no gap.
    let mut tx = TenantTx::begin(&web, a).await.unwrap();
    audit::record(&mut tx, "x.undone", by, json!({}))
        .await
        .unwrap();
    drop(tx);
    let worker = pool("feed_worker").await;
    let mut tx = TenantTx::begin(&worker, a).await.unwrap();
    audit::record(&mut tx, "x.third", Actor::default(), json!({}))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // The operator does not say by name who it was.
    let operator = direct("feed_superadmin").lazy_pool();
    let mut tx = TenantTx::begin(&operator, a).await.unwrap();
    audit::record(&mut tx, "x.fourth", by, json!({}))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let email = Some(format!("{user}@example.com"));
    let ip = Some("192.0.2.9".to_owned());
    let entry =
        |seq, kind: &str, email: &Option<String>, ip: &Option<String>, action: &str, details| {
            (
                seq,
                kind.to_owned(),
                email.clone(),
                ip.clone(),
                action.to_owned(),
                details,
            )
        };
    let expected = [
        entry(1, "user", &email, &ip, "x.first", json!({"n": 1})),
        entry(2, "user", &email, &ip, "x.second", json!({})),
        entry(3, "system", &None, &None, "x.third", json!({})),
        entry(4, "operator", &None, &None, "x.fourth", json!({})),
    ];
    assert_eq!(entries(&mut db, a).await, expected);

    // Not in another's name, and not in the operator's log.
    for chain in [b, Uuid::nil()] {
        let mut tx = TenantTx::begin(&web, chain).await.unwrap();
        let refused = audit::record(&mut tx, "x.forged", by, json!({})).await;
        assert!(refused.is_err(), "{chain}");
    }
    let unscoped = sqlx::query("SELECT app.audit('x.y', NULL, NULL, '{}')");
    assert!(unscoped.execute(&web).await.is_err());
    assert_eq!(breaks(a).await, None);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn nobody_can_change_the_log_and_whoever_does_is_noticed() {
    let mut db = connect("postgres").await;
    let (tenant, _) = tenant(&mut db).await;
    let web = pool("feed_web").await;
    for _ in 0..5 {
        let mut tx = TenantTx::begin(&web, tenant).await.unwrap();
        audit::record(
            &mut tx,
            "x.y",
            Actor::default(),
            json!({"b": "ü", "a": 1.50}),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let changes = [
        "UPDATE app.audit_log SET action = 'x.z' WHERE tenant_id = $1 AND seq = 3",
        "UPDATE app.audit_log SET at = at + interval '1 microsecond' WHERE tenant_id = $1 AND seq = 3",
        "UPDATE app.audit_log SET actor = tenant_id WHERE tenant_id = $1 AND seq = 3",
        "UPDATE app.audit_log SET ip = '192.0.2.1' WHERE tenant_id = $1 AND seq = 3",
        "UPDATE app.audit_log SET details = '{}' WHERE tenant_id = $1 AND seq = 3",
        "UPDATE app.audit_log SET actor_kind = 'system' WHERE tenant_id = $1 AND seq = 3",
        "DELETE FROM app.audit_log WHERE tenant_id = $1 AND seq = 2",
        "DELETE FROM app.audit_log WHERE tenant_id = $1 AND seq < 3",
    ];
    for sql in changes {
        for role in [
            "feed_web",
            "feed_worker",
            "feed_superadmin",
            "feed_migrator",
            "postgres",
        ] {
            let mut connection = connect(role).await;
            sqlx::query("SELECT set_config('app.tenant_id', $1, false)")
                .bind(tenant.to_string())
                .execute(&mut connection)
                .await
                .unwrap();
            let done = sqlx::query(sql).bind(tenant).execute(&mut connection).await;
            // The owner is subject to row level security, so finds nothing.
            let untouched = done.as_ref().map_or(true, |done| done.rows_affected() == 0);
            assert!(untouched, "{role}: {sql}");
        }
        // Even somebody who switches the protection off leaves traces.
        let mut tx = sqlx::Connection::begin(&mut db).await.unwrap();
        sqlx::query("SET LOCAL session_replication_role = replica")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(sql)
            .bind(tenant)
            .execute(&mut *tx)
            .await
            .unwrap();
        let broken: Option<i64> =
            sqlx::query_scalar("SELECT seq FROM app.audit_breaks() WHERE tenant_id = $1")
                .bind(tenant)
                .fetch_optional(&mut *tx)
                .await
                .unwrap();
        assert_eq!(broken, Some(3), "{sql}");
        tx.rollback().await.unwrap();
    }
    assert!(
        sqlx::query("TRUNCATE app.audit_log")
            .execute(&mut db)
            .await
            .is_err()
    );
    assert_eq!(breaks(tenant).await, None);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn simultaneous_entries_form_one_chain() {
    let mut db = connect("postgres").await;
    let (tenant, _) = tenant(&mut db).await;
    let web = pool("feed_web").await;
    let writes = (0..20).map(|_| {
        let web = web.clone();
        tokio::spawn(async move {
            let mut tx = TenantTx::begin(&web, tenant).await.unwrap();
            audit::record(&mut tx, "x.y", Actor::default(), json!({}))
                .await
                .unwrap();
            tx.commit().await.unwrap();
        })
    });
    for write in writes.collect::<Vec<_>>() {
        write.await.unwrap();
    }
    let found = entries(&mut db, tenant).await;
    assert!(found.iter().map(|entry| entry.0).eq(1..=20));
    assert_eq!(breaks(tenant).await, None);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_change_of_plan_is_on_record_however_it_comes_about() {
    let mut db = connect("postgres").await;
    let (tenant, _) = tenant(&mut db).await;
    let mut operator = connect("feed_superadmin").await;
    let set = async |plan: Option<&str>, db: &mut PgConnection| -> bool {
        sqlx::query_scalar("SELECT app.set_plan($1, $2)")
            .bind(tenant)
            .bind(plan)
            .fetch_one(db)
            .await
            .unwrap()
    };
    assert!(set(Some("team"), &mut operator).await);
    sqlx::query(
        "INSERT INTO app.billing (tenant_id, subscription_id, plan, unpaid_since)
         VALUES ($1, 's', 'pro', now() - interval '20 days')",
    )
    .bind(tenant)
    .execute(&mut db)
    .await
    .unwrap();
    let state = "SELECT plan || ' ' || status FROM app.tenants WHERE id = $1";
    sqlx::query("SELECT app.update_status(NULL)")
        .execute(&pool("feed_worker").await)
        .await
        .unwrap();
    let now: String = sqlx::query_scalar(state)
        .bind(tenant)
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert_eq!(
        now, "team active",
        "a fixed plan does not depend on payments"
    );

    assert!(set(None, &mut operator).await);
    let now: String = sqlx::query_scalar(state)
        .bind(tenant)
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert_eq!(now, "pro paused");
    let found: Vec<_> = entries(&mut db, tenant)
        .await
        .into_iter()
        .map(|(_, kind, _, _, action, details)| (kind, action, details))
        .collect();
    let operator = |action: &str, from: &str, to: &str| {
        (
            "operator".to_owned(),
            action.to_owned(),
            json!({"from": from, "to": to}),
        )
    };
    assert_eq!(
        found,
        [
            operator("plan.changed", "free", "team"),
            operator("plan.changed", "team", "pro"),
            operator("plan.status_changed", "active", "paused"),
        ]
    );
}

/// Gives a tenant something in every column that holds sealed values, and returns
/// these values.
async fn seal_everywhere(
    db: &mut PgConnection,
    web: &PgPool,
    ring: &KeyRing,
    tenant: Uuid,
    user: Uuid,
) -> Vec<Vec<u8>> {
    let feed = Uuid::new_v4();
    let mut tx = TenantTx::begin(web, tenant).await.unwrap();
    keystore::create(&mut tx, ring).await.unwrap();
    let mut sealed = Vec::new();
    for purpose in [
        Purpose::Totp(user),
        Purpose::WebhookSecret(feed),
        Purpose::ModelKey,
        Purpose::PushTopic,
        Purpose::PushWebhook,
        Purpose::Email,
    ] {
        sealed.push(
            keystore::seal(&mut tx, ring, purpose, b"secret")
                .await
                .unwrap(),
        );
    }
    tx.commit().await.unwrap();
    sqlx::query("INSERT INTO app.feeds (id, url, adapter, host) VALUES ($1, 'webhook:' || $1::uuid, 'webhook', 'x')")
        .bind(feed)
        .execute(&mut *db)
        .await
        .unwrap();
    for (sql, value) in [
        (
            "UPDATE app.users SET totp_secret = $2, totp_pending = $2 WHERE tenant_id = $1",
            0,
        ),
        (
            "INSERT INTO app.webhooks (tenant_id, secret, feed_id) SELECT $1, $2, $3",
            1,
        ),
        (
            "INSERT INTO app.model_settings (tenant_id, endpoint, model, api_key) VALUES ($1, 'https://x.test/', 'x', $2)",
            2,
        ),
        (
            "INSERT INTO app.push_channels (tenant_id, kind, address) VALUES ($1, 'ntfy', $2)",
            3,
        ),
        (
            "INSERT INTO app.push_channels (tenant_id, kind, address) VALUES ($1, 'webhook', $2)",
            4,
        ),
    ] {
        let query = sqlx::query(sql).bind(tenant).bind(&sealed[value]);
        let query = if sql.contains("$3") {
            query.bind(feed)
        } else {
            query
        };
        query.execute(&mut *db).await.unwrap();
    }
    sealed
}

/// Every column that holds something sealed, or a new one would become unreadable
/// 16 days after a rotation.
#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_new_key_replaces_the_old_one_everywhere() {
    let mut db = connect("postgres").await;
    let ring = key_ring();
    let (tenant, user) = tenant(&mut db).await;
    let web = pool("feed_web").await;
    let sealed = seal_everywhere(&mut db, &web, &ring, tenant, user).await;

    let operator = direct("feed_superadmin").lazy_pool();
    let mut tx = TenantTx::begin(&operator, tenant).await.unwrap();
    assert_eq!(keystore::rotate(&mut tx, &ring).await.unwrap(), 2);
    tx.commit().await.unwrap();

    // Hashes, and keys that are wrapped by another.
    let others = [
        "app.audit_log.hash",
        "app.admin_access.token_hash",
        "app.auth_tokens.token_hash",
        "app.feed_items.entry_key",
        "app.feeds.body_hash",
        "app.invitations.token_hash",
        "app.items.content_hash",
        "app.recovery_codes.code_hash",
        "app.sessions.token_hash",
        "keystore.tenant_keys.wrapped_dek",
    ];
    let columns: Vec<(String, String)> = sqlx::query_as(
        "SELECT table_schema || '.' || table_name, column_name::text FROM information_schema.columns
         WHERE table_schema IN ('app', 'keystore') AND data_type = 'bytea' ORDER BY 1, 2",
    )
    .fetch_all(&mut db)
    .await
    .unwrap();
    let mut checked = 0;
    let mut tx = TenantTx::begin(&web, tenant).await.unwrap();
    for (table, column) in columns {
        if others.contains(&format!("{table}.{column}").as_str()) {
            continue;
        }
        let sql = format!("SELECT {column} FROM {table} WHERE tenant_id = $1");
        let values: Vec<Vec<u8>> = sqlx::query_scalar(AssertSqlSafe(sql))
            .bind(tenant)
            .fetch_all(&mut db)
            .await
            .unwrap();
        assert!(
            !values.is_empty(),
            "{table}.{column}: fill it here, and seal it anew in rotate()"
        );
        for value in values {
            assert_eq!(value[1..5], [0, 0, 0, 2], "{table}.{column}");
            checked += 1;
        }
    }
    assert_eq!(checked, 6);
    let secret: Vec<u8> = sqlx::query_scalar("SELECT totp_secret FROM app.users")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let opened = keystore::open(&mut tx, &ring, Purpose::Totp(user), &secret).await;
    assert_eq!(opened.unwrap().as_slice(), b"secret");

    // A message queued before still opens, for a while.
    let queued = sealed.last().unwrap();
    let opened = keystore::open(&mut tx, &ring, Purpose::Email, queued).await;
    assert_eq!(opened.unwrap().as_slice(), b"secret");
    drop(tx);
    for (age, left) in [("15 days", 2), ("17 days", 1)] {
        sqlx::query(
            "UPDATE keystore.tenant_keys SET retired_at = now() - $2::interval
             WHERE tenant_id = $1 AND retired_at IS NOT NULL",
        )
        .bind(tenant)
        .bind(age)
        .execute(&mut db)
        .await
        .unwrap();
        sqlx::query("SELECT app.purge_expired()")
            .execute(&pool("feed_worker").await)
            .await
            .unwrap();
        let keys: i64 =
            sqlx::query_scalar("SELECT count(*) FROM keystore.tenant_keys WHERE tenant_id = $1")
                .bind(tenant)
                .fetch_one(&mut db)
                .await
                .unwrap();
        assert_eq!(keys, left, "{age}");
    }
}
