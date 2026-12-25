//! Checks database privileges against real Postgres and pgBouncer containers.
//! Run with `scripts/test-db.sh`.

#![allow(clippy::unwrap_used, reason = "integration test")]

use std::path::Path;

use feed_db::{DbConfig, MIGRATOR};
use secrecy::SecretString;
use sqlx::{
    AssertSqlSafe, ConnectOptions, Connection, PgConnection, Row,
    postgres::{PgPoolOptions, PgSslMode},
};
use tokio::sync::OnceCell;

const INSUFFICIENT_PRIVILEGE: &str = "42501";
const RUNTIME_ROLES: [&str; 2] = ["feed_web", "feed_worker"];

fn setting(key: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| panic!("{key} is unset; run scripts/test-db.sh"))
}

fn config(role: &str, port_key: &str) -> DbConfig {
    let short = role.strip_prefix("feed_").unwrap();
    let file = Path::new(&setting("FEED_TEST_SECRETS")).join(format!("db_{short}_password"));
    DbConfig {
        host: "127.0.0.1".to_owned(),
        port: setting(port_key).parse().unwrap(),
        name: "feed".to_owned(),
        user: role.to_owned(),
        password: SecretString::from(std::fs::read_to_string(file).unwrap().trim_end()),
        ssl_mode: PgSslMode::Disable,
        ssl_root_cert: None,
        max_connections: 1,
    }
}

/// Connects to Postgres directly, with migrations applied.
async fn connect(role: &str) -> PgConnection {
    static MIGRATED: OnceCell<()> = OnceCell::const_new();
    MIGRATED
        .get_or_init(|| async {
            let mut migrator = direct("feed_migrator").await;
            MIGRATOR.run(&mut migrator).await.unwrap();
        })
        .await;
    direct(role).await
}

async fn direct(role: &str) -> PgConnection {
    config(role, "FEED_TEST_PG_PORT")
        .connect_options()
        .connect()
        .await
        .unwrap()
}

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
async fn only_superadmin_bypasses_rls_and_nobody_is_superuser() {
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
        ("feed_migrator", false),
        ("feed_pgbouncer", false),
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
        let options = config(role, "FEED_TEST_POOL_PORT").connect_options();
        let mut connection = options.connect().await.unwrap();
        connection.ping().await.unwrap();
    }
    for role in ["feed_superadmin", "feed_migrator"] {
        let options = config(role, "FEED_TEST_POOL_PORT").connect_options();
        assert!(options.connect().await.is_err(), "{role} got through");
    }
}

/// The property tenant isolation will rest on: with transaction pooling, a
/// tenant id set by one request must be gone when the next request reuses the
/// same server connection.
#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn transaction_local_settings_do_not_leak_through_the_pool() {
    const READ: &str =
        "SELECT coalesce(current_setting('app.tenant_id', true), ''), pg_backend_pid()";
    let options = config("feed_web", "FEED_TEST_POOL_PORT").connect_options();
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .unwrap();

    let mut first = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind("tenant-a")
        .execute(&mut *first)
        .await
        .unwrap();
    let inside: (String, i32) = sqlx::query_as(READ).fetch_one(&mut *first).await.unwrap();
    first.commit().await.unwrap();
    assert_eq!(inside.0, "tenant-a");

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
