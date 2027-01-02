//! Tenant A must see nothing of tenant B, in any table, forever. Tables are
//! discovered from the catalog, so a new one fails here until it is protected
//! and seeded. Run with `scripts/test-db.sh`.
#![allow(clippy::unwrap_used, reason = "integration test")]

use feed_crypto::Purpose;
use feed_db::{TenantTx, keystore};
use feed_testing::{connect, key_ring, pool};
use sqlx::{AssertSqlSafe, PgConnection, PgPool};
use uuid::Uuid;

/// Tables that may exist without a tenant, each for a stated reason.
const NOT_TENANT_DATA: [&str; 6] = [
    "app.installation", // a random id
    "app.loose_items",  // ids of pool items that are about to be deleted
    "app.object_trash", // names of objects that are about to be deleted
    "app.plans",        // the same for everybody, and nobody can change it
    "app.search_queue", // ids of pool items, without saying who has them
    "app.throttle",     // consulted before the tenant is known; holds only hashes
];
/// The shared pool holds public data once for all tenants. Those who may see it
/// is the subject of `the_pool_is_visible_only_through_own_rows`.
const POOL: [&str; 4] = [
    "app.classifications",
    "app.feed_items",
    "app.feeds",
    "app.items",
];
const ROLES: [&str; 2] = ["feed_web", "feed_worker"];
const INSUFFICIENT_PRIVILEGE: &str = "42501";

struct Table {
    name: String,
    /// The column that holds the tenant id.
    key: &'static str,
}

async fn tenant_tables(db: &mut PgConnection) -> Vec<Table> {
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT n.nspname || '.' || c.relname
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
           AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast', 'pgmq', 'public')
           AND c.relname NOT LIKE '%\\_probe'
         ORDER BY 1",
    )
    .fetch_all(db)
    .await
    .unwrap();
    assert!(names.len() > NOT_TENANT_DATA.len());
    names
        .into_iter()
        .filter(|name| !NOT_TENANT_DATA.contains(&name.as_str()) && !POOL.contains(&name.as_str()))
        .map(|name| Table {
            key: if name == "app.tenants" {
                "id"
            } else {
                "tenant_id"
            },
            name,
        })
        .collect()
}

/// Puts at least one row for a new tenant into every table.
async fn seed(db: &mut PgConnection) -> Uuid {
    let (tenant, user) = (Uuid::new_v4(), Uuid::new_v4());
    for sql in [
        "INSERT INTO app.tenants (id, slug, name) VALUES ($1, 't-' || $2::uuid, 'x')",
        "INSERT INTO app.users (id, tenant_id, email) VALUES ($2, $1, $2::uuid || '@example.com')",
        "INSERT INTO app.sessions
             (id, tenant_id, user_id, token_hash, awaiting_totp, user_agent, ip, expires_at)
         VALUES ($2, $1, $2, uuid_send($2), false, '', '192.0.2.1', now() + interval '1 day')",
        "INSERT INTO app.auth_tokens (token_hash, tenant_id, user_id, purpose, expires_at)
         VALUES (uuid_send($2), $1, $2, 'reset_password', now() + interval '1 day')",
        "INSERT INTO app.recovery_codes (tenant_id, user_id, code_hash)
         VALUES ($1, $2, uuid_send($2))",
        "INSERT INTO app.oauth_identities (provider, subject, tenant_id, user_id)
         VALUES ('github', $2::uuid::text, $1, $2)",
        "INSERT INTO keystore.tenant_keys (tenant_id, version, kek_id, wrapped_dek)
         VALUES ($1, 1, 'test', uuid_send($2))",
        "INSERT INTO app.feeds (id, url, adapter, host)
         SELECT $2, 'https://example.com/' || $2::uuid, 'rss', 'x' WHERE $1::uuid IS NOT NULL",
        "INSERT INTO app.items (id, content_hash, title, body_clean)
         SELECT $2, uuid_send($2), 't', 'b' WHERE $1::uuid IS NOT NULL",
        "INSERT INTO app.feed_items (feed_id, entry_key, item_id)
         SELECT $2, uuid_send($2), $2 WHERE $1::uuid IS NOT NULL",
        "INSERT INTO app.subscriptions (tenant_id, feed_id) VALUES ($1, $2)",
        // Waits for the tenant's own model, so that the job below has a purpose.
        // Expiry, in another test, deletes jobs without one.
        "INSERT INTO app.tenant_items (tenant_id, item_id, feed_id, own_model)
         VALUES ($1, $2, $2, true)",
        "INSERT INTO app.webhooks (feed_id, tenant_id, secret) VALUES ($2, $1, '')",
        "INSERT INTO app.classifications
             (item_id, tier, priority_hint, model_score, entities, summary, model_version, prompt_version)
         SELECT $2, 'news', 1, 1, '[]', '', 'm', 1 WHERE $1::uuid IS NOT NULL",
        "INSERT INTO app.tenant_classifications
             (tenant_id, item_id, tier, priority_hint, model_score, entities, summary, model_version, prompt_version)
         VALUES ($1, $2, 'news', 1, 1, '[]', '', 'm', 1)",
        "INSERT INTO app.classification_jobs (item_id, tenant_id) VALUES ($2, $1)",
        "INSERT INTO app.failed_classification (item_id, tenant_id, attempts, error)
         VALUES ($2, $1, 3, 'x')",
        "INSERT INTO app.model_usage (tenant_id, day, calls)
         SELECT $1, app.today(), 1 WHERE $2::uuid IS NOT NULL",
        "INSERT INTO app.model_settings (tenant_id, endpoint, model, api_key)
         VALUES ($1, 'https://example.com/', 'm', uuid_send($2))",
        "INSERT INTO app.invitations (id, tenant_id, email, token_hash, expires_at)
         VALUES ($2, $1, 'invited@example.com', uuid_send($2), now() + interval '1 day')",
        "INSERT INTO app.item_usage (tenant_id, day, feed_id, items, left_out)
         VALUES ($1, app.today(), $2, 1, 1)",
        "INSERT INTO app.billing (tenant_id, subscription_id) VALUES ($1, $2::uuid::text)",
        "INSERT INTO app.push_channels (tenant_id, kind, address) VALUES ($1, 'ntfy', uuid_send($2))",
        "INSERT INTO app.push_schedule (tenant_id, next_daily_at, next_weekly_at)
         SELECT $1, 'infinity', 'infinity' WHERE $2::uuid IS NOT NULL",
        "INSERT INTO app.alerts (tenant_id, item_id, sent_at) VALUES ($1, $2, now())",
        "INSERT INTO app.admin_access (session_id, tenant_id, token_hash, expires_at)
         VALUES ($2, $1, uuid_send($2), now())",
        "INSERT INTO app.audit_log (tenant_id, seq, at, actor_kind, action, details, hash)
         VALUES ($1, 1, now(), 'user', 'x.x', '{}', uuid_send($2))",
        "INSERT INTO app.policies (tenant_id, keywords)
         SELECT $1, '{x}' WHERE $2::uuid IS NOT NULL",
    ] {
        sqlx::query(sql)
            .bind(tenant)
            .bind(user)
            .execute(&mut *db)
            .await
            .unwrap();
    }
    tenant
}

/// Runs `sql` with `$1` bound to `other`. `None` means the role lacks the
/// privilege altogether, which protects the data just as well.
async fn attempt(tx: &mut PgConnection, sql: String, other: Uuid) -> Option<i64> {
    match sqlx::query_scalar(AssertSqlSafe(sql))
        .bind(other)
        .fetch_one(tx)
        .await
    {
        Ok(count) => Some(count),
        Err(error) => {
            let code = error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code);
            assert_eq!(code.as_deref(), Some(INSUFFICIENT_PRIVILEGE), "{error}");
            None
        }
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn every_table_is_protected_by_a_tenant_policy() {
    let mut db = connect("postgres").await;
    for table in tenant_tables(&mut db).await {
        let (enabled, forced, keyed): (bool, bool, bool) = sqlx::query_as(
            "SELECT relrowsecurity, relforcerowsecurity,
                    EXISTS (SELECT FROM pg_attribute
                            WHERE attrelid = c.oid AND attname = $2 AND attnotnull)
             FROM pg_class c WHERE c.oid = $1::regclass",
        )
        .bind(&table.name)
        .bind(table.key)
        .fetch_one(&mut db)
        .await
        .unwrap();
        let name = &table.name;
        assert!(keyed, "{name} has no {} column", table.key);
        assert!(enabled && forced, "{name} must ENABLE and FORCE RLS");

        // Whatever applies to a runtime role must be the tenant comparison.
        let policies: Vec<(Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT qual, with_check FROM pg_policies
             WHERE schemaname || '.' || tablename = $1
               AND roles && ARRAY['public', 'feed_web', 'feed_worker']::name[]",
        )
        .bind(name)
        .fetch_all(&mut db)
        .await
        .unwrap();
        assert!(!policies.is_empty(), "{name} has no policy");
        let expected = format!("({} = app.current_tenant())", table.key);
        for (using, check) in policies {
            assert_eq!(using.as_deref(), Some(expected.as_str()), "{name}");
            assert_eq!(check, None, "{name}: USING also governs writes");
        }
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn tenant_a_sees_and_changes_nothing_of_tenant_b() {
    let mut db = connect("postgres").await;
    let (a, b) = (seed(&mut db).await, seed(&mut db).await);
    let tables = tenant_tables(&mut db).await;
    for Table { name, key } in &tables {
        let seeded = attempt(
            &mut db,
            format!("SELECT count(*) FROM {name} WHERE {key} = $1"),
            b,
        );
        assert!(seeded.await > Some(0), "seed() must add a row to {name}");
    }

    for role in ROLES {
        let pool: PgPool = pool(role).await;
        let mut readable = 0;
        for Table { name, key } in &tables {
            let theirs = format!("SELECT count(*) FROM {name} WHERE {key} = $1");
            let all = format!("SELECT count(*) FROM {name} WHERE $1::uuid IS NOT NULL");

            let mut tx = TenantTx::begin(&pool, a).await.unwrap();
            let seen = attempt(&mut tx, theirs.clone(), b).await;
            assert!(matches!(seen, None | Some(0)), "{role} reads {name}");
            drop(tx);

            // Without this, a policy that hides everything would pass too.
            let mut tx = TenantTx::begin(&pool, a).await.unwrap();
            let own = attempt(&mut tx, theirs, a).await;
            assert_ne!(own, Some(0), "{role} cannot see its own {name}");
            readable += i32::from(own.is_some());
            drop(tx);

            let mut unscoped = pool.begin().await.unwrap();
            let seen = attempt(&mut unscoped, all, b).await;
            assert!(
                matches!(seen, None | Some(0)),
                "{role} reads {name} without a tenant"
            );
            drop(unscoped);

            let mut tx = TenantTx::begin(&pool, a).await.unwrap();
            let delete = format!(
                "WITH gone AS (DELETE FROM {name} WHERE {key} = $1 RETURNING 1)
                 SELECT count(*) FROM gone"
            );
            let gone = attempt(&mut tx, delete, b).await;
            assert!(matches!(gone, None | Some(0)), "{role} deletes from {name}");
            drop(tx);

            let columns: Vec<String> = sqlx::query_scalar(
                "SELECT attname::text FROM pg_attribute
                 WHERE attrelid = $1::regclass AND attnum > 0 AND NOT attisdropped
                   AND has_column_privilege($2::name, attrelid, attnum, 'UPDATE')",
            )
            .bind(name)
            .bind(role)
            .fetch_all(&mut db)
            .await
            .unwrap();
            for column in columns {
                let mut tx = TenantTx::begin(&pool, a).await.unwrap();
                let update = format!(
                    "WITH hit AS (UPDATE {name} SET {column} = {column} WHERE {key} = $1
                                  RETURNING 1) SELECT count(*) FROM hit"
                );
                let hit = attempt(&mut tx, update, b).await;
                assert!(
                    matches!(hit, None | Some(0)),
                    "{role} updates {name}.{column}"
                );
            }
        }
        assert!(readable > 0, "{role} reads nothing, so this proves nothing");
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
#[expect(clippy::too_many_lines, reason = "a list")]
async fn the_pool_is_visible_only_through_own_rows() {
    let mut db = connect("postgres").await;
    let (a, _) = (seed(&mut db).await, seed(&mut db).await);
    for table in POOL {
        let protected: bool = sqlx::query_scalar(
            "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class
             WHERE oid = $1::regclass",
        )
        .bind(table)
        .fetch_one(&mut db)
        .await
        .unwrap();
        assert!(protected, "{table} must ENABLE and FORCE RLS");
    }

    let web = pool("feed_web").await;
    let count = |table| format!("SELECT count(*) FROM {table} WHERE $1::uuid IS NOT NULL");
    for table in ["app.feeds", "app.items", "app.classifications"] {
        let a = seed(&mut db).await;
        let mut tx = TenantTx::begin(&web, a).await.unwrap();
        assert_eq!(attempt(&mut tx, count(table), a).await, Some(1), "{table}");
        drop(tx);
        let mut unscoped = web.begin().await.unwrap();
        let seen = attempt(&mut unscoped, count(table), a).await;
        assert_eq!(seen, Some(0), "{table} without a tenant");
        drop(unscoped);

        // Unsubscribed or never delivered: the row is still there, but gone
        // for this tenant.
        let link = if table == "app.feeds" {
            "subscriptions"
        } else {
            "tenant_items"
        };
        let unlink = format!("DELETE FROM app.{link} WHERE tenant_id = $1");
        sqlx::query(AssertSqlSafe(unlink))
            .bind(a)
            .execute(&mut db)
            .await
            .unwrap();
        let mut tx = TenantTx::begin(&web, a).await.unwrap();
        assert_eq!(attempt(&mut tx, count(table), a).await, Some(0), "{table}");
    }
    for statement in [
        "SELECT count(*) FROM app.feed_items WHERE $1::uuid IS NOT NULL",
        "WITH w AS (INSERT INTO app.feeds (id, url, adapter, host) VALUES ($1, 'x', 'rss', 'x')
                    RETURNING 1) SELECT count(*) FROM w",
        "WITH w AS (UPDATE app.items SET title = 'x' WHERE id = $1 RETURNING 1)
         SELECT count(*) FROM w",
        "WITH w AS (INSERT INTO app.tenant_items (tenant_id, item_id, feed_id)
                    VALUES ($1, $1, $1) RETURNING 1) SELECT count(*) FROM w",
        "WITH w AS (UPDATE app.classifications SET summary = 'x' WHERE item_id = $1 RETURNING 1)
         SELECT count(*) FROM w",
        "WITH w AS (UPDATE app.tenant_items SET priority = 1 WHERE tenant_id = $1 RETURNING 1)
         SELECT count(*) FROM w",
        "WITH w AS (UPDATE app.tenant_items SET state = 'classified' WHERE tenant_id = $1 RETURNING 1)
         SELECT count(*) FROM w",
        "WITH w AS (UPDATE app.users SET role = 'superadmin' WHERE tenant_id = $1 RETURNING 1)
         SELECT count(*) FROM w",
        "WITH w AS (INSERT INTO app.users (id, tenant_id, email, role)
                    VALUES (gen_random_uuid(), $1, 'x@example.com', 'member') RETURNING 1)
         SELECT count(*) FROM w",
        "WITH w AS (DELETE FROM app.tenants WHERE id = $1 RETURNING 1) SELECT count(*) FROM w",
        "WITH w AS (UPDATE app.tenants SET plan_fixed = true WHERE id = $1 RETURNING 1)
         SELECT count(*) FROM w",
        "SELECT count(app.set_plan($1, 'team'))",
        "SELECT count(app.delete_tenant($1, NULL))",
        "SELECT count(app.take_down($1, 'x'))",
        "SELECT count(app.restore_feed($1))",
        "SELECT count(app.retry_parked($1, $1))",
        "SELECT count(app.collect_garbage(1)) WHERE $1::uuid IS NOT NULL",
        "SELECT count(*) FROM app.audit_breaks() WHERE $1::uuid IS NOT NULL",
        "SELECT count(*) FROM app.object_trash WHERE $1::uuid IS NOT NULL",
        "WITH w AS (INSERT INTO app.admin_access (session_id, tenant_id, token_hash, expires_at)
                         VALUES ($1, $1, uuid_send($1), now()) RETURNING 1)
         SELECT count(*) FROM w",
        "SELECT count(*) FROM app.search_queue WHERE $1::uuid IS NOT NULL",
        "SELECT count(app.queue_all_for_search()) WHERE $1::uuid IS NOT NULL",
        "WITH w AS (UPDATE app.model_usage SET calls = 0 WHERE tenant_id = $1 RETURNING 1)
         SELECT count(*) FROM w",
        "SELECT count(api_key) FROM app.model_settings WHERE tenant_id = $1",
        "SELECT count(*) FROM app.claim_calls(false, 1, $1, '1 minute')",
        "SELECT count(*) FROM app.claim_scorings(false, true, 1, $1, '1 minute')",
        "SELECT count(app.drop_idle_classifications()) WHERE $1::uuid IS NOT NULL",
        "SELECT count(app.uses_own_model($1))",
        "SELECT count(*) FROM app.scoring_targets($1, $1, $1, 1)",
        "SELECT count(app.apply_scores($1, 'failed', '{}', '{}', '{}'))",
        "SELECT count(app.finish_classification($1, $1, $1, 'x'))",
        "SELECT count(app.release_classifications($1))",
        "SELECT count(app.deliver($1, '{}', $1, 1))",
        "SELECT count(app.deliver_to(ARRAY[$1], $1, '{}'))",
        "WITH w AS (UPDATE app.tenants SET plan = 'team' WHERE id = $1 RETURNING 1) SELECT count(*) FROM w",
        "WITH w AS (UPDATE app.tenants SET status = 'active' WHERE id = $1 RETURNING 1) SELECT count(*) FROM w",
        "WITH w AS (UPDATE app.tenants SET stripe_customer_id = 'x' WHERE id = $1 RETURNING 1)
         SELECT count(*) FROM w",
        "WITH w AS (UPDATE app.plans SET sources = 9 WHERE $1::uuid IS NOT NULL RETURNING 1)
         SELECT count(*) FROM w",
        "WITH w AS (UPDATE app.billing SET unpaid_since = NULL WHERE tenant_id = $1 RETURNING 1)
         SELECT count(*) FROM w",
        "WITH w AS (UPDATE app.item_usage SET items = 0 WHERE tenant_id = $1 RETURNING 1)
         SELECT count(*) FROM w",
        "WITH w AS (UPDATE app.subscriptions SET suspended = false WHERE tenant_id = $1 RETURNING 1)
         SELECT count(*) FROM w",
        "SELECT count(app.limit_sources($1))",
        "SELECT count(app.update_status($1))",
        "SELECT count(app.expire_items(1)) WHERE $1::uuid IS NOT NULL",
        "SELECT count(*) FROM app.claim_billing(1, $1, '1 minute')",
        "SELECT count(address) FROM app.push_channels WHERE tenant_id = $1",
        "WITH w AS (UPDATE app.push_channels SET address = '' WHERE tenant_id = $1 RETURNING 1)
         SELECT count(*) FROM w",
        "WITH w AS (INSERT INTO app.alerts (tenant_id, item_id) VALUES ($1, gen_random_uuid())
                    RETURNING 1) SELECT count(*) FROM w",
        "SELECT count(app.push_kinds($1))",
        "SELECT count(app.queue_push($1, '{}'))",
        "SELECT count(app.queue_pushes(1)) WHERE $1::uuid IS NOT NULL",
        "SELECT count(app.raise_alerts(ARRAY[$1], ARRAY[$1]))",
        "SELECT count(*) FROM pgmq.send('push', '{}') WHERE $1::uuid IS NOT NULL",
        "SELECT count(app.apply_billing($1, $1, 'team', 'x', false, NULL, NULL, false))",
    ] {
        let mut tx = TenantTx::begin(&web, a).await.unwrap();
        assert_eq!(
            attempt(&mut tx, statement.to_owned(), a).await,
            None,
            "{statement}"
        );
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn rows_cannot_be_written_into_another_tenant() {
    let mut db = connect("postgres").await;
    let (a, b) = (seed(&mut db).await, seed(&mut db).await);
    let pool = pool("feed_web").await;
    let mut tx = TenantTx::begin(&pool, a).await.unwrap();
    let error = sqlx::query("INSERT INTO app.users (id, tenant_id, email) VALUES ($1, $2, $3)")
        .bind(Uuid::new_v4())
        .bind(b)
        .bind(format!("{}@example.com", Uuid::new_v4()))
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("row-level security"), "{error}");
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn expiry_deletes_only_what_has_expired() {
    let mut db = connect("postgres").await;
    let (live, expired) = (seed(&mut db).await, seed(&mut db).await);
    for table in ["app.sessions", "app.auth_tokens", "app.invitations"] {
        let sql = format!(
            "UPDATE {table} SET expires_at = now() - interval '1 second' WHERE tenant_id = $1"
        );
        sqlx::query(AssertSqlSafe(sql))
            .bind(expired)
            .execute(&mut db)
            .await
            .unwrap();
    }
    sqlx::query("SELECT app.purge_expired()")
        .execute(&pool("feed_worker").await)
        .await
        .unwrap();
    for table in ["app.sessions", "app.auth_tokens", "app.invitations"] {
        let sql = format!("SELECT count(*) FROM {table} WHERE tenant_id = $1");
        assert_eq!(
            attempt(&mut db, sql.clone(), live).await,
            Some(1),
            "{table}"
        );
        assert_eq!(attempt(&mut db, sql, expired).await, Some(0), "{table}");
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn deleting_a_tenant_destroys_its_key_and_every_row() {
    let mut db = connect("postgres").await;
    let ring = key_ring();
    let tenant = seed(&mut db).await;
    sqlx::query("DELETE FROM keystore.tenant_keys WHERE tenant_id = $1")
        .bind(tenant)
        .execute(&mut db)
        .await
        .unwrap();
    let web = pool("feed_web").await;
    let mut tx = TenantTx::begin(&web, tenant).await.unwrap();
    keystore::create(&mut tx, &ring).await.unwrap();
    let sealed = keystore::seal(&mut tx, &ring, Purpose::Email, b"secret")
        .await
        .unwrap();
    let opened = keystore::open(&mut tx, &ring, Purpose::Email, &sealed).await;
    assert_eq!(opened.unwrap().as_slice(), b"secret");
    tx.commit().await.unwrap();

    let mut operator = connect("feed_superadmin").await;
    let delete = "SELECT app.delete_tenant($1, NULL)";
    for done in [true, false] {
        let deleted: bool = sqlx::query_scalar(delete)
            .bind(tenant)
            .fetch_one(&mut operator)
            .await
            .unwrap();
        assert_eq!(deleted, done);
    }
    // The key is gone at once, and with it the accounts.
    let mut tx = TenantTx::begin(&web, tenant).await.unwrap();
    let opened = keystore::open(&mut tx, &ring, Purpose::Email, &sealed).await;
    assert!(matches!(opened.err(), Some(keystore::KeyError::Missing)));
    drop(tx);
    let users = "SELECT count(*) FROM app.users WHERE tenant_id = $1".to_owned();
    assert_eq!(attempt(&mut db, users, tenant).await, Some(0));

    // And all the rest soon after.
    let worker = pool("feed_worker").await;
    while sqlx::query_scalar::<_, i32>("SELECT app.collect_garbage(100)")
        .fetch_one(&worker)
        .await
        .unwrap()
        > 0
    {}
    for Table { name, key } in tenant_tables(&mut db).await {
        let sql = format!("SELECT count(*) FROM {name} WHERE {key} = $1");
        assert_eq!(attempt(&mut db, sql, tenant).await, Some(0), "{name}");
    }
}
