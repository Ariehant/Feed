//! Backs up and restores real databases. Needs Postgres' client programs, and the
//! containers that `scripts/test-db.sh` starts.

#![allow(clippy::unwrap_used, reason = "integration test")]

use std::process::Command;

use feed_backup::{Vault, back_up, dumps, restore, save_keys, take_over};
use feed_crypto::Purpose;
use feed_db::{DbConfig, MIGRATOR, TenantTx, keystore};
use feed_store::{Store, raw_key};
use feed_testing::{direct, key_ring};
use secrecy::ExposeSecret;
use sqlx::{AssertSqlSafe, ConnectOptions, PgConnection, PgPool};
use uuid::Uuid;

async fn run(db: &mut PgConnection, sql: &str) {
    sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
        .execute(db)
        .await
        .unwrap();
}

/// A database of its own, since others have tenants without keys.
struct Database(String);

impl Database {
    async fn create() -> Self {
        let name = format!("backup_{}", Uuid::new_v4().simple());
        let mut server = direct("postgres")
            .connect_options()
            .connect()
            .await
            .unwrap();
        run(
            &mut server,
            &format!("CREATE DATABASE {name} OWNER feed_migrator"),
        )
        .await;
        run(
            &mut server,
            &format!(
                "REVOKE ALL ON DATABASE {name} FROM PUBLIC;
                 GRANT CONNECT ON DATABASE {name} TO feed_web, feed_backup;"
            ),
        )
        .await;
        let database = Self(name);
        let roles = include_str!("../../../deploy/postgres/initdb/10-roles.sql");
        let (_, schemas) = roles.split_once("\\connect feed\n").unwrap();
        run(&mut database.connect("postgres").await, schemas).await;
        let mut migrator = database.connect("feed_migrator").await;
        MIGRATOR.run(&mut migrator).await.unwrap();
        database
    }

    fn config(&self, role: &str) -> DbConfig {
        DbConfig {
            name: self.0.clone(),
            ..direct(role)
        }
    }

    async fn connect(&self, role: &str) -> PgConnection {
        self.config(role).connect_options().connect().await.unwrap()
    }

    /// Everything that defines the database, apart from its data.
    fn schema(&self) -> String {
        let db = self.config("postgres");
        let output = Command::new("pg_dump")
            .args(["--schema-only", "--host", &db.host, "--username", &db.user])
            .args(["--port", &db.port.to_string(), &db.name])
            .env("PGPASSWORD", db.password.expose_secret())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let schema = String::from_utf8(output.stdout).unwrap();
        // Comments name the owner of an extension's functions. The others are random.
        let lines = schema.lines().filter(|line| {
            !(line.starts_with("--") || line.starts_with("\\restrict") || line.starts_with("\\un"))
        });
        lines.collect::<Vec<_>>().join("\n")
    }
}

/// A tenant with a user, a second factor, and an item somebody pushed to it.
struct Tenant {
    id: Uuid,
    user: Uuid,
    item: Uuid,
    original: String,
}

async fn tenant(db: &Database, originals: &Store, shared: Uuid) -> Tenant {
    let tenant = Tenant {
        id: Uuid::new_v4(),
        user: Uuid::new_v4(),
        item: Uuid::new_v4(),
        original: format!("original of {}", Uuid::new_v4()),
    };
    let hash = blake3::hash(tenant.original.as_bytes());
    let key = raw_key(&hash);
    let content = tenant.original.clone().into_bytes();
    originals.put(&key, content.into()).await.unwrap();

    let Tenant { id, user, item, .. } = tenant;
    let feed = Uuid::new_v4();
    let pool = PgPool::connect_lazy_with(db.config("postgres").connect_options());
    let mut tx = TenantTx::begin(&pool, id).await.unwrap();
    run(
        &mut tx,
        &format!(
            "INSERT INTO app.tenants (id, slug, name) VALUES ('{id}', 't-{id}', E'tab\\there');
             INSERT INTO app.users (id, tenant_id, email) VALUES ('{user}', '{id}', '{user}@example.com');
             INSERT INTO app.sessions (id, tenant_id, user_id, token_hash, awaiting_totp, user_agent, ip, expires_at)
             VALUES (gen_random_uuid(), '{id}', '{user}', '\\x{}', false, 'x', '::1', now() + interval '1 day');
             INSERT INTO app.feeds (id, url, adapter, host, title)
             VALUES ('{feed}', 'webhook:{feed}', 'webhook', '', 'private title');
             INSERT INTO app.items (id, content_hash, title, body_clean, body_raw_key)
             VALUES ('{item}', '\\x{}', 'private item', E'two\\nlines \\\\ and more', '{key}');
             INSERT INTO app.feed_items (feed_id, entry_key, item_id) VALUES ('{feed}', 'a', '{item}');
             INSERT INTO app.tenant_items (tenant_id, item_id, feed_id, duplicate_of)
             VALUES ('{id}', '{item}', '{feed}', NULL), ('{id}', '{shared}', '{feed}', '{item}');
             SELECT pgmq.send('webhook', '{{\"tenant\": \"{id}\", \"sealed\": \"x\"}}');
             SELECT app.audit('sign_in.completed', '{user}', '::1', '{{}}');",
            id.simple(),
            hash.to_hex(),
        ),
    )
    .await;
    let ring = key_ring();
    keystore::create(&mut tx, &ring).await.unwrap();
    let purpose = Purpose::Totp(user);
    sqlx::query("UPDATE app.users SET totp_secret = $1 WHERE id = $2")
        .bind(keystore::seal(&mut tx, &ring, purpose, b"s").await.unwrap())
        .bind(user)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO app.webhooks (feed_id, tenant_id, secret) VALUES ($1, $2, $3)")
        .bind(feed)
        .bind(id)
        .bind(
            keystore::seal(&mut tx, &ring, Purpose::WebhookSecret(feed), b"k")
                .await
                .unwrap(),
        )
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    tenant
}

/// How many rows in the whole database mention `text`.
async fn mentions(db: &Database, text: &str) -> i64 {
    let mut connection = db.connect("postgres").await;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT format('%I.%I', schemaname, tablename) FROM pg_tables
         WHERE schemaname IN ('app', 'pgmq', 'keystore', 'public')",
    )
    .fetch_all(&mut connection)
    .await
    .unwrap();
    let mut total = 0;
    for table in tables {
        let sql = format!("SELECT count(*) FROM {table} t WHERE strpos(t::text, $1) > 0");
        let found: i64 = sqlx::query_scalar(AssertSqlSafe(sql))
            .bind(text)
            .fetch_one(&mut connection)
            .await
            .unwrap();
        total += found;
    }
    total
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn a_dump_comes_back_without_those_who_left_since() {
    let (db, ring) = (Database::create().await, key_ring());
    let (originals, bucket) = (Store::in_memory(), Store::in_memory());
    let shared = Uuid::new_v4();
    let mut admin = db.connect("postgres").await;
    run(
        &mut admin,
        &format!(
            "INSERT INTO app.feeds (id, url, adapter, host) VALUES ('{shared}', 'https://example.com/', 'rss', 'example.com');
             INSERT INTO app.items (id, content_hash, title, body_clean)
             VALUES ('{shared}', '\\x{}', 'public item', '');
             INSERT INTO app.feed_items (feed_id, entry_key, item_id) VALUES ('{shared}', 'a', '{shared}');",
            shared.simple(),
        ),
    )
    .await;
    let stays = tenant(&db, &originals, shared).await;
    let leaves = tenant(&db, &originals, shared).await;

    let vault = Vault::create(bucket.clone(), &ring).await.unwrap();
    let role = db.config("feed_backup");
    let dump = back_up(&role, &originals, &vault, &ring).await.unwrap();
    assert_eq!(dumps(&vault).await.unwrap()[0].0, dump);

    // As it was: nobody has left yet.
    let first = Database(format!("{}_first", db.0));
    let superuser = db.config("postgres");
    let restored = restore(&superuser, &vault, &ring, &dump, &first.0)
        .await
        .unwrap();
    assert_eq!((restored.shredded, restored.orphans), (0, 0));
    assert_eq!(first.schema(), db.schema());
    let mut connection = first.connect("postgres").await;
    // The second factors and the webhooks' keys.
    let opened = keystore::check_all(&mut connection, &ring).await.unwrap();
    assert_eq!(opened, 4);
    let (items, sessions, breaks, queued): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM app.tenant_items), (SELECT count(*) FROM app.sessions),
                (SELECT count(*) FROM app.audit_breaks()), pgmq.send('webhook', '{}')",
    )
    .fetch_one(&mut connection)
    .await
    .unwrap();
    assert_eq!((items, sessions, breaks, queued), (4, 0, 0, 3));
    let body: String = sqlx::query_scalar("SELECT body_clean FROM app.items WHERE id = $1")
        .bind(stays.item)
        .fetch_one(&mut connection)
        .await
        .unwrap();
    assert_eq!(body, "two\nlines \\ and more");

    // One leaves. The dump stays as it is, only the backup of the keys changes.
    let deleted: bool = sqlx::query_scalar("SELECT app.delete_tenant($1, NULL)")
        .bind(leaves.id)
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert!(deleted);
    save_keys(&mut db.connect("feed_backup").await, &vault, &ring)
        .await
        .unwrap();

    let second = Database(format!("{}_second", db.0));
    let restored = restore(&superuser, &vault, &ring, &dump, &second.0)
        .await
        .unwrap();
    assert!(restored.shredded >= 8, "{restored:?}");
    for (tenant, left) in [(&stays, false), (&leaves, true)] {
        for id in [tenant.id, tenant.user] {
            let found = mentions(&second, &id.to_string()).await;
            assert_eq!(found == 0, left, "{restored:?}");
        }
    }
    assert_eq!(mentions(&second, "private item").await, 1);
    assert_eq!(mentions(&second, "public item").await, 1);
    let mut connection = second.connect("postgres").await;
    assert_eq!(
        keystore::check_all(&mut connection, &ring).await.unwrap(),
        2
    );

    // A dump made before the rest is cleared away does not have it either, not even
    // what only the backup key would have sealed.
    let later = back_up(&role, &originals, &vault, &ring).await;
    let later = later.unwrap();
    let third = Database(format!("{}_third", db.0));
    let restored = restore(&superuser, &vault, &ring, &later, &third.0)
        .await
        .unwrap();
    assert_eq!(restored.shredded, 0, "{restored:?}");
    assert_eq!(mentions(&third, "private item").await, 1);
    assert_eq!(mentions(&third, &leaves.id.to_string()).await, 0);

    drop((admin, connection));
    let aside = take_over(&superuser, &third.0).await.unwrap();
    assert_eq!(mentions(&db, "private item").await, 1);
    assert_eq!(mentions(&Database(aside), "private item").await, 2);
}

#[tokio::test]
#[ignore = "needs scripts/test-db.sh"]
async fn no_backup_without_every_tenants_key() {
    let (db, ring) = (Database::create().await, key_ring());
    let vault = Vault::create(Store::in_memory(), &ring).await.unwrap();
    let role = db.config("feed_backup");
    back_up(&role, &Store::in_memory(), &vault, &ring)
        .await
        .unwrap();

    let sql = "INSERT INTO app.tenants (id, slug, name) VALUES (gen_random_uuid(), 'x1', 'x')";
    run(&mut db.connect("postgres").await, sql).await;
    let error = back_up(&role, &Store::in_memory(), &vault, &ring).await;
    assert!(error.unwrap_err().to_string().contains("have no key"));
    assert_eq!(dumps(&vault).await.unwrap().len(), 1);

    // Another database, such as a new one after a disaster, does not replace anything.
    let other = Database::create().await.config("feed_backup");
    let error = back_up(&other, &Store::in_memory(), &vault, &ring).await;
    assert!(error.unwrap_err().to_string().contains("another database"));
}
