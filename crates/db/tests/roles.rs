//! Checks database privileges against real Postgres and pgBouncer containers.
//! Run with `scripts/test-db.sh`.

#![allow(clippy::unwrap_used, reason = "integration test")]

use feed_db::{MIGRATOR, TenantTx};
use feed_testing::{connect, pool, pooled};
use sqlx::{AssertSqlSafe, ConnectOptions, Connection, PgConnection, Row};
use uuid::Uuid;

const INSUFFICIENT_PRIVILEGE: &str = "42501";
const RUNTIME_ROLES: [&str; 2] = ["feed_web", "feed_worker"];

async fn run(connection: &mut PgConnection, sql: &str) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
        .execute(connection)
        .await
        .map(drop)
}

async fn assert_denied(role: &str, sql: &str) {
    let mut connection = connect(role).await;
    let error = run(&mut connection, sql)
        .await
        .expect_err(&format!("{role} was allowed to run: {sql}"));
    let code = error
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .unwrap();
    assert_eq!(code, INSUFFICIENT_PRIVILEGE, "{role}: {sql}: {error}");
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn runtime_roles_cannot_change_the_schema() {
    let mut migrator = connect("feed_migrator").await;
    run(&mut migrator, "CREATE TABLE app.ddl_probe (id int)")
        .await
        .unwrap();
    for role in RUNTIME_ROLES {
        for sql in [
            "ALTER TABLE app.ddl_probe ADD COLUMN extra int",
            "ALTER TABLE app.ddl_probe DISABLE ROW LEVEL SECURITY",
            "DROP TABLE app.ddl_probe",
            "CREATE TABLE app.injected (id int)",
            "CREATE TABLE public.injected (id int)",
            "CREATE SCHEMA injected",
            "CREATE ROLE injected",
            "SET ROLE feed_superadmin",
            "SET ROLE feed_migrator",
            "SET ROLE feed_resolver",
        ] {
            assert_denied(role, sql).await;
        }
    }
    run(&mut migrator, "DROP TABLE app.ddl_probe")
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn new_tables_are_unreachable_until_granted() {
    let mut migrator = connect("feed_migrator").await;
    run(&mut migrator, "CREATE TABLE app.grant_probe (id int)")
        .await
        .unwrap();
    for role in ["feed_web", "feed_worker", "feed_superadmin"] {
        assert_denied(role, "SELECT * FROM app.grant_probe").await;
    }
    run(&mut migrator, "DROP TABLE app.grant_probe")
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn the_web_role_cannot_choose_anyones_role() {
    for sql in [
        "UPDATE app.users SET role = 'superadmin'",
        "INSERT INTO app.users (id, tenant_id, email, role)
         VALUES (gen_random_uuid(), gen_random_uuid(), 'x@example.com', 'superadmin')",
        "UPDATE app.tenants SET plan = 'team'",
    ] {
        assert_denied("feed_web", sql).await;
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn the_backup_role_reads_everything_and_changes_nothing() {
    for sql in [
        "INSERT INTO app.loose_items VALUES (gen_random_uuid())",
        "UPDATE app.users SET role = 'superadmin'",
        "DELETE FROM keystore.tenant_keys",
        "TRUNCATE app.audit_log",
        "CREATE TABLE app.injected (id int)",
        "SET ROLE feed_migrator",
        "SELECT rolpassword FROM pg_authid",
    ] {
        assert_denied("feed_backup", sql).await;
    }
    let mut backup = connect("feed_backup").await;
    let sql = "SELECT FROM app.users, keystore.tenant_keys, app.installation, pgmq.q_email";
    run(&mut backup, sql).await.unwrap();
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn only_two_bypass_rls_and_nobody_is_superuser() {
    let mut connection = connect("feed_web").await;
    let rows = sqlx::query(
        "SELECT rolname::text, rolbypassrls, rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication
         FROM pg_roles WHERE rolname LIKE 'feed\\_%' ORDER BY rolname",
    )
    .fetch_all(&mut connection)
    .await
    .unwrap();
    let roles: Vec<(String, bool, bool)> = rows
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect();
    let expected = [
        ("feed_backup", true),
        ("feed_migrator", false),
        ("feed_pgbouncer", false),
        ("feed_resolver", false),
        ("feed_superadmin", true),
        ("feed_web", false),
        ("feed_worker", false),
    ];
    assert_eq!(
        roles,
        expected.map(|(name, bypass)| (name.to_owned(), bypass, false))
    );
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn no_role_can_keep_the_database_busy_for_ever() {
    for role in ["feed_web", "feed_worker", "feed_superadmin", "feed_backup"] {
        let limits: (i32, i32) = sqlx::query_as(
            "SELECT extract(epoch FROM current_setting('statement_timeout')::interval)::int,
                    extract(epoch FROM current_setting('idle_in_transaction_session_timeout')::interval)::int",
        )
        .fetch_one(&mut connect(role).await)
        .await
        .unwrap();
        assert!(limits.0 > 0 && limits.1 > 0, "{role}: {limits:?}");
    }
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn password_verifiers_and_migration_history_are_private() {
    for role in RUNTIME_ROLES {
        assert_denied(role, "SELECT * FROM pgbouncer.lookup('feed_web')").await;
        assert_denied(role, "SELECT rolpassword FROM pg_authid").await;
        assert_denied(role, "SELECT * FROM public._sqlx_migrations").await;
    }
    let mut pooler = connect("feed_pgbouncer").await;
    let visible: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM unnest(ARRAY['postgres', 'feed_migrator', 'feed_superadmin']) r,
         LATERAL pgbouncer.lookup(r)",
    )
    .fetch_one(&mut pooler)
    .await
    .unwrap();
    assert_eq!(visible, 0);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn queues_work_for_the_migrator_and_are_closed_to_runtime_roles() {
    let mut migrator = connect("feed_migrator").await;
    run(&mut migrator, "SELECT pgmq.create('probe')")
        .await
        .unwrap();
    run(&mut migrator, "SELECT pgmq.send('probe', '{\"n\": 1}')")
        .await
        .unwrap();
    let body: String = sqlx::query_scalar("SELECT message::text FROM pgmq.read('probe', 30, 1)")
        .fetch_one(&mut migrator)
        .await
        .unwrap();
    assert_eq!(body, "{\"n\": 1}");
    for role in RUNTIME_ROLES {
        assert_denied(role, "SELECT pgmq.send('probe', '{}')").await;
        assert_denied(role, "SELECT * FROM pgmq.q_probe").await;
    }
    run(&mut migrator, "SELECT pgmq.drop_queue('probe')")
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn migrations_are_idempotent() {
    let mut migrator = connect("feed_migrator").await;
    MIGRATOR.run(&mut migrator).await.unwrap();
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn pool_admits_only_runtime_roles() {
    for role in RUNTIME_ROLES {
        let options = pooled(role).connect_options();
        let mut connection = options.connect().await.unwrap();
        connection.ping().await.unwrap();
    }
    for role in ["feed_superadmin", "feed_migrator"] {
        let options = pooled(role).connect_options();
        assert!(options.connect().await.is_err(), "{role} got through");
    }
}

/// Server connections are shared between requests, so a tenant id that outlived
/// its transaction would hand one tenant's data to whoever comes next. Commits,
/// because a rollback would undo even a session-wide setting.
#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn the_tenant_does_not_outlive_its_transaction() {
    const READ: &str =
        "SELECT coalesce(current_setting('app.tenant_id', true), ''), pg_backend_pid()";
    let pool = pool("feed_web").await;
    let tenant = Uuid::new_v4();

    let mut tx = TenantTx::begin(&pool, tenant).await.unwrap();
    let inside: (String, i32) = sqlx::query_as(READ).fetch_one(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(inside.0, tenant.to_string());

    // Other tests share the pooler, so retry until the same backend comes back.
    for _ in 0..100 {
        let after: (String, i32) = sqlx::query_as(READ).fetch_one(&pool).await.unwrap();
        assert_eq!(after.0, "");
        if after.1 == inside.1 {
            return;
        }
    }
    panic!("the original server connection was never reused");
}
