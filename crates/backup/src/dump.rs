//! Writes a dump.

use std::io::Write;

use anyhow::{Context, ensure};
use feed_crypto::KeyRing;
use feed_db::DbConfig;
use flate2::{Compression, write::GzEncoder};
use futures_util::TryStreamExt;
use sqlx::{AssertSqlSafe, Connection, PgConnection};
use uuid::Uuid;

use crate::{
    catalog::{self, Manifest},
    postgres,
    vault::{Deks, Keystore, Vault},
};

/// Rows are compressed and sealed in frames of about this size, so that is what has to fit
/// into memory. One frame has rows of one table and one owner.
const FRAME: usize = 4 << 20;
/// Frames are stored together in objects of about this size.
const PART: usize = 16 << 20;
/// Before each frame: the table's number and the frame's length.
pub(crate) const FRAME_HEAD: usize = 6;

const SNAPSHOT: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY";

/// Brings the backup of the key store up to date. That is what makes a deleted tenant's
/// data unreadable in all dumps, so it happens much more often than these.
///
/// # Errors
/// If a tenant has no key, the KEK is wrong, or the bucket has another database's keys.
pub async fn save_keys(db: &mut PgConnection, vault: &Vault, ring: &KeyRing) -> anyhow::Result<()> {
    let mut tx = db.begin_with(SNAPSHOT).await?;
    keys(&mut tx, vault, ring).await?;
    tx.commit().await?;
    Ok(())
}

async fn keys(db: &mut PgConnection, vault: &Vault, ring: &KeyRing) -> anyhow::Result<Deks> {
    let (installation, rows): (Uuid, String) = sqlx::query_as(
        "SELECT i.id, (SELECT coalesce(json_agg(k ORDER BY k.tenant_id, k.version), '[]')::text
                       FROM keystore.tenant_keys k)
         FROM app.installation i",
    )
    .fetch_one(&mut *db)
    .await?;
    let keystore = Keystore {
        installation,
        rows: serde_json::value::RawValue::from_string(rows)?,
    };
    let deks = keystore.open(ring).context("a tenant's key")?;
    let live: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM app.tenants WHERE deleted_at IS NULL")
        .fetch_all(db)
        .await?;
    let missing = live.iter().filter(|tenant| !deks.knows(**tenant)).count();
    ensure!(missing == 0, "{missing} tenants have no key");
    keystore.save(vault).await?;
    Ok(deks)
}

/// The names of originals, and whose they are.
pub(crate) type Originals = Vec<(String, Option<Uuid>)>;

/// Writes a dump. Returns the keys it is sealed with, and which originals it refers to.
pub(crate) async fn dump(
    connection: &mut PgConnection,
    db: &DbConfig,
    vault: &Vault,
    ring: &KeyRing,
    name: &str,
) -> anyhow::Result<(Deks, Originals)> {
    let mut tx = connection.begin_with(SNAPSHOT).await?;
    // Of the same moment as the rows, or a tenant could be missing that just signed up.
    let deks = keys(&mut tx, vault, ring).await?;

    let snapshot: String = sqlx::query_scalar("SELECT pg_export_snapshot()")
        .fetch_one(&mut *tx)
        .await?;
    let mut pg_dump = postgres::client("pg_dump", db);
    pg_dump.args(["--format=custom", "--schema-only", "--snapshot", &snapshot]);
    let schema = postgres::run(pg_dump, b"").await?;
    vault.put(&format!("dumps/{name}/schema"), &schema).await?;

    let mut tables = catalog::tables(&mut tx).await?;
    let mut parts = Parts {
        vault,
        deks: &deks,
        prefix: format!("dumps/{name}/rows-"),
        current: Vec::new(),
        written: 0,
    };
    for (number, table) in tables.iter_mut().enumerate() {
        let number = u16::try_from(number)?;
        let copied = copy(&mut tx, &catalog::rows(table), number, &mut parts).await;
        table.rows = copied.with_context(|| table.name.clone())?;
    }
    parts.flush().await?;
    let manifest = Manifest {
        tables,
        sequences: catalog::sequences(&mut tx).await?,
        references: catalog::references(&mut tx).await?,
        parts: parts.written,
    };
    let originals = sqlx::query_as(AssertSqlSafe(catalog::originals()))
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    let content = serde_json::to_vec(&manifest)?;
    vault
        .put(&format!("dumps/{name}/manifest"), &content)
        .await?;
    Ok((deks, originals))
}

/// Stores the rows that a statement returns, and how many it were.
async fn copy(
    db: &mut PgConnection,
    statement: &str,
    table: u16,
    parts: &mut Parts<'_>,
) -> anyhow::Result<u64> {
    let mut rows = db.copy_out_raw(statement).await?;
    let (mut owner, mut frame, mut count, mut total) = (None, Vec::new(), 0, 0);
    while let Some(row) = rows.try_next().await? {
        // In this format each message is one row, and a line break within is escaped.
        let split = row.iter().position(|byte| *byte == b'\t');
        let (whose, row) = row.split_at(split.context("a row without an owner")?);
        ensure!(row.ends_with(b"\n"), "a row without an end");
        let whose = match whose {
            b"" => None,
            id => Some(Uuid::try_parse_ascii(id)?),
        };
        if whose != owner || frame.len() >= FRAME {
            total += parts.add(table, owner, &frame, count).await?;
            (owner, count) = (whose, 0);
            frame.clear();
        }
        frame.extend_from_slice(&row[1..]);
        count += 1;
    }
    Ok(total + parts.add(table, owner, &frame, count).await?)
}

struct Parts<'a> {
    vault: &'a Vault,
    deks: &'a Deks,
    prefix: String,
    current: Vec<u8>,
    written: u32,
}

impl Parts<'_> {
    /// Adds a frame. Returns how many rows are now in the dump: none of them, if their
    /// owner has no key any more.
    async fn add(
        &mut self,
        table: u16,
        owner: Option<Uuid>,
        frame: &[u8],
        rows: u64,
    ) -> anyhow::Result<u64> {
        if frame.is_empty() {
            return Ok(0);
        }
        let mut packed = GzEncoder::new(Vec::new(), Compression::default());
        packed.write_all(frame)?;
        let Some(sealed) = self.deks.seal(owner, &packed.finish()?) else {
            return Ok(0);
        };
        self.current.extend(table.to_be_bytes());
        self.current
            .extend(u32::try_from(sealed.len())?.to_be_bytes());
        self.current.extend(sealed);
        if self.current.len() >= PART {
            self.flush().await?;
        }
        Ok(rows)
    }

    async fn flush(&mut self) -> anyhow::Result<()> {
        if !self.current.is_empty() {
            let name = part(&self.prefix, self.written);
            self.vault.put(&name, &self.current).await?;
            self.current.clear();
            self.written += 1;
        }
        Ok(())
    }
}

pub(crate) fn part(prefix: &str, number: u32) -> String {
    format!("{prefix}{number:05}")
}
