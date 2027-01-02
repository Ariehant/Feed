//! Brings a dump back.

use std::io::Read;

use anyhow::{Context, ensure};
use feed_crypto::KeyRing;
use feed_db::DbConfig;
use flate2::read::GzDecoder;
use sqlx::{AssertSqlSafe, ConnectOptions, PgConnection};

use crate::{
    catalog::{Manifest, Reference},
    dump::{FRAME_HEAD, part},
    postgres,
    vault::{Deks, Keystore, Vault},
};

/// What a restore brought back.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Restored {
    pub rows: u64,
    /// Rows that stay sealed, because their tenant has been deleted since.
    pub shredded: u64,
    /// Rows that went with them, and keys of tenants that are not in the dump.
    pub orphans: u64,
}

/// Restores a dump into a new database `into`, which replaces one of that name. `db` has to
/// be a superuser's connection to the database that the roles were set up with.
///
/// # Errors
/// If anything is missing or was altered. The database is then incomplete.
pub async fn restore(
    db: &DbConfig,
    vault: &Vault,
    ring: &KeyRing,
    dump: &str,
    into: &str,
) -> anyhow::Result<Restored> {
    let manifest = vault.get(&format!("dumps/{dump}/manifest")).await?;
    let manifest: Manifest = serde_json::from_slice(&manifest)?;
    let (keystore, deks) = Keystore::keys(vault, ring).await?;
    let schema = vault.get(&format!("dumps/{dump}/schema")).await?;

    create(db, into).await?;
    let target = DbConfig {
        host: db.host.clone(),
        name: into.to_owned(),
        user: db.user.clone(),
        password: db.password.clone(),
        ssl_root_cert: db.ssl_root_cert.clone(),
        ..*db
    };
    apply(&target, "pre-data", &schema).await?;
    let mut to = target.connect_options().connect().await?;
    let mut restored = Restored::default();
    load(&mut to, vault, &deks, dump, &manifest, &mut restored).await?;
    // Before there are any triggers and constraints, which would object.
    sqlx::query(
        "INSERT INTO keystore.tenant_keys
         SELECT * FROM json_populate_recordset(NULL::keystore.tenant_keys, $1::text::json)",
    )
    .bind(keystore.rows.get())
    .execute(&mut to)
    .await?;
    restored.orphans = remove_orphans(&mut to, &manifest.references).await?;
    for sequence in &manifest.sequences {
        if let Some(last) = sequence.last_value {
            sqlx::query("SELECT setval($1::regclass, $2)")
                .bind(&sequence.name)
                .bind(last)
                .execute(&mut to)
                .await?;
        }
    }
    apply(&target, "post-data", &schema).await?;
    // The index may be of another time, and payments went on.
    sqlx::raw_sql(
        "SELECT app.queue_all_for_search();
         UPDATE app.billing SET sync_due_at = now();
         ANALYZE;",
    )
    .execute(&mut to)
    .await?;
    Ok(restored)
}

/// Makes an empty database that the same roles may use.
async fn create(db: &DbConfig, name: &str) -> anyhow::Result<()> {
    let mut connection = db.connect_options().connect().await?;
    let grants: Vec<String> = sqlx::query_scalar(
        "SELECT format('GRANT %s ON DATABASE %I TO %I', a.privilege_type, $1, r.rolname)
         FROM pg_database d, aclexplode(d.datacl) a JOIN pg_roles r ON r.oid = a.grantee
         WHERE d.datname = current_database()",
    )
    .bind(name)
    .fetch_all(&mut connection)
    .await?;
    let name = quoted(name);
    for statement in [
        "SET client_min_messages = warning".to_owned(),
        format!("DROP DATABASE IF EXISTS {name}"),
        format!("CREATE DATABASE {name} OWNER feed_migrator TEMPLATE template0"),
        format!("REVOKE ALL ON DATABASE {name} FROM PUBLIC"),
    ]
    .into_iter()
    .chain(grants)
    {
        sqlx::raw_sql(AssertSqlSafe(statement))
            .execute(&mut connection)
            .await?;
    }
    Ok(())
}

async fn apply(db: &DbConfig, section: &str, schema: &[u8]) -> anyhow::Result<()> {
    let mut pg_restore = postgres::client("pg_restore", db);
    pg_restore.args([
        "--exit-on-error",
        "--single-transaction",
        "--section",
        section,
    ]);
    postgres::run(pg_restore, schema).await?;
    Ok(())
}

async fn load(
    db: &mut PgConnection,
    vault: &Vault,
    deks: &Deks,
    dump: &str,
    manifest: &Manifest,
    restored: &mut Restored,
) -> anyhow::Result<()> {
    let mut rows = vec![0; manifest.tables.len()];
    for number in 0..manifest.parts {
        let content = vault
            .get(&part(&format!("dumps/{dump}/rows-"), number))
            .await?;
        let mut rest = content.as_slice();
        while let Some((head, after)) = rest.split_first_chunk::<FRAME_HEAD>() {
            let [a, b, length @ ..] = *head;
            let number = usize::from(u16::from_be_bytes([a, b]));
            let length = usize::try_from(u32::from_be_bytes(length))?;
            let (frame, next) = after.split_at_checked(length).context("a cut off frame")?;
            rest = next;
            let table = manifest.tables.get(number).context("an unknown table")?;
            let Some(packed) = deks.open(frame)? else {
                continue;
            };
            let mut text = Vec::new();
            GzDecoder::new(packed.as_slice()).read_to_end(&mut text)?;
            let columns = table.columns.join(", ");
            let statement = format!("COPY {} ({columns}) FROM STDIN", table.name);
            let mut copy = db.copy_in_raw(&statement).await?;
            copy.send(text).await?;
            let loaded = copy.finish().await.with_context(|| table.name.clone())?;
            rows[number] += loaded;
            restored.rows += loaded;
        }
        ensure!(rest.is_empty(), "a cut off part");
    }
    for (table, loaded) in manifest.tables.iter().zip(rows) {
        let missing = table.rows.checked_sub(loaded);
        restored.shredded += missing.with_context(|| format!("too much in {}", table.name))?;
    }
    Ok(())
}

/// Removes what refers to something that did not come back, until nothing does.
async fn remove_orphans(
    db: &mut PgConnection,
    references: &[Reference],
) -> Result<u64, sqlx::Error> {
    let mut total = 0;
    loop {
        let before = total;
        for reference in references {
            let pairs = reference
                .child_columns
                .iter()
                .zip(&reference.parent_columns);
            let same: Vec<String> = pairs
                .map(|(child, parent)| format!("p.{parent} = c.{child}"))
                .collect();
            let set = |with: &str| -> Vec<String> {
                let columns = reference.child_columns.iter();
                columns.map(|column| format!("{column} {with}")).collect()
            };
            let (child, parent) = (&reference.child, &reference.parent);
            let orphaned = format!(
                "c.{} AND NOT EXISTS (SELECT FROM {parent} p WHERE {})",
                set("IS NOT NULL").join(" AND c."),
                same.join(" AND ")
            );
            let statement = if reference.nullable {
                let empty = set("= NULL").join(", ");
                format!("UPDATE {child} c SET {empty} WHERE {orphaned}")
            } else {
                format!("DELETE FROM {child} c WHERE {orphaned}")
            };
            let changed = sqlx::query(AssertSqlSafe(statement))
                .execute(&mut *db)
                .await?;
            total += changed.rows_affected();
        }
        if total == before {
            return Ok(total);
        }
    }
}

/// Puts the database `restored` in the place of the one that `db` connects to, which stays
/// under a new name. Returns that.
///
/// # Errors
/// If anybody else is connected to either.
pub async fn take_over(db: &DbConfig, restored: &str) -> anyhow::Result<String> {
    let aside = format!("{}_before_{}", db.name, uuid::Uuid::new_v4().simple());
    let mut connection = db.connect_options().database("postgres").connect().await?;
    let (name, aside_name) = (quoted(&db.name), quoted(&aside));
    let swap = format!(
        "BEGIN;
         ALTER DATABASE {name} RENAME TO {aside_name};
         ALTER DATABASE {} RENAME TO {name};
         COMMIT;",
        quoted(restored)
    );
    sqlx::raw_sql(AssertSqlSafe(swap))
        .execute(&mut connection)
        .await
        .context("is something else still connected to the database?")?;
    Ok(aside)
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}
